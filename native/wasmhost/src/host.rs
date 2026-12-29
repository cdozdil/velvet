//! The Wasmtime half: engine, components, and guest calls that are driven
//! from outside.
//!
//! A guest call is a future that this crate polls itself, with no async
//! runtime. When the guest calls `velvet:provider/http.fetch`, the import
//! parks its request in the call's [`Mailbox`] and suspends the guest fiber;
//! [`Call::step`] then returns [`Step::NeedHttp`] with the encoded request.
//! The embedder performs (or refuses) the request under its own policy, posts
//! the response, and steps again. The host is therefore never called back,
//! holds no credentials, and opens no sockets.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use wasmtime::component::{Component, HasSelf, Linker, Val};
use wasmtime::{
    Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig, Store, StoreLimits,
    StoreLimitsBuilder, Trap,
};

use crate::codec::{self, Reader, put_bytes, put_option};

pub const MAX_MEMORY: usize = 128 * 1024 * 1024;
/// Bytes the host will lift out of one guest call, imports and result alike.
pub const LIFT_ALLOWANCE: usize = 4 << 20;
pub const EPOCH_TICK: Duration = Duration::from_millis(10);
const MAX_TABLE_ELEMENTS: usize = 10_000;
const CORE_INSTANCES: u32 = 16;
const TABLES: u32 = 8;

mod v1 {
    wasmtime::component::bindgen!({
        inline: "package velvet:wasmhost-v1; world host { import velvet:provider/http@0.1.0; }",
        path: "../../wit/velvet-provider.wit",
        imports: { default: async },
    });
    pub use velvet::provider::http;
}

mod v2 {
    wasmtime::component::bindgen!({
        inline: "package velvet:wasmhost-v2; world host { import velvet:provider/http@0.2.0; }",
        path: "../../wit/velvet-provider-v2.wit",
        imports: { default: async },
    });
    pub use velvet::provider::http;
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why an operation failed. The numbers are ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Fault {
    Invalid = -1,
    Panic = -2,
    Compile = -3,
    Load = -4,
    Link = -5,
    Trap = -6,
    Limit = -7,
    Codec = -8,
    State = -9,
}

#[derive(Debug)]
pub struct Failure {
    pub fault: Fault,
    /// The `wasmtime::Trap` discriminant for [`Fault::Trap`], else -1.
    pub trap: i32,
    pub message: String,
}

impl Failure {
    pub fn new(fault: Fault, message: impl Into<String>) -> Self {
        Self {
            fault,
            trap: -1,
            message: message.into(),
        }
    }

    /// Classify an error out of instantiation or a guest call.
    fn guest(error: &wasmtime::Error) -> Self {
        let message = format!("{error:#}");
        let limited = match error.downcast_ref::<Trap>() {
            Some(Trap::HostcallFuelExhausted | Trap::AllocationTooLarge) => true,
            Some(trap) => {
                return Self {
                    fault: Fault::Trap,
                    trap: *trap as i32,
                    message,
                };
            }
            None => {
                error.is::<wasmtime::PoolConcurrencyLimitError>()
                    || message.contains("resource limit exceeded")
            }
        };
        Self::new(if limited { Fault::Limit } else { Fault::Link }, message)
    }
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

/// Advances the epoch while at least one guest is on a CPU and parks on a
/// condvar (no wakeups) otherwise. Waiting for the embedder to answer an HTTP
/// request does not count: only [`Call::step`] holds an [`Active`].
struct Ticker {
    state: Mutex<TickerState>,
    wake: Condvar,
}

#[derive(Default)]
struct TickerState {
    active: usize,
    stopped: bool,
}

struct Active<'a>(&'a Ticker);

impl Ticker {
    fn run(&self, engine: &Engine) {
        loop {
            {
                let idle = |s: &mut TickerState| s.active == 0 && !s.stopped;
                let state = self
                    .wake
                    .wait_while(lock(&self.state), idle)
                    .unwrap_or_else(PoisonError::into_inner);
                if state.stopped {
                    return;
                }
            }
            std::thread::sleep(EPOCH_TICK);
            engine.increment_epoch();
        }
    }

    fn enter(&self) -> Active<'_> {
        let mut state = lock(&self.state);
        state.active += 1;
        if state.active == 1 {
            self.wake.notify_one();
        }
        Active(self)
    }
}

impl Drop for Active<'_> {
    fn drop(&mut self) {
        lock(&self.0.state).active -= 1;
    }
}

/// The engine and its epoch thread. Components and calls hold it too, so the
/// embedder may close things in any order without a guest losing its clock.
pub struct Host(Arc<Inner>);

struct Inner {
    engine: Engine,
    linker: Linker<State>,
    flags: String,
    ticker: Arc<Ticker>,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn config(pool_slots: u32) -> (Config, String) {
    let mut pool = PoolingAllocationConfig::default();
    pool.total_component_instances(pool_slots)
        .total_core_instances(pool_slots * CORE_INSTANCES)
        .total_memories(pool_slots)
        .total_tables(pool_slots * TABLES)
        .total_stacks(pool_slots)
        .max_core_instances_per_component(CORE_INSTANCES)
        .max_memories_per_component(1)
        .max_tables_per_component(TABLES)
        .max_memories_per_module(1)
        .max_tables_per_module(TABLES)
        .table_elements(MAX_TABLE_ELEMENTS)
        .max_memory_size(MAX_MEMORY);
    let mut config = Config::new();
    config
        .wasm_component_model(true)
        .epoch_interruption(true)
        .generate_address_map(false)
        .allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    let flags = format!(
        "component-model=1;epoch-interruption=1;address-map=0;allocator=pooling;\
         pool-slots={pool_slots};max-memory={MAX_MEMORY};memories=1;\
         table-elements={MAX_TABLE_ELEMENTS};core-instances={CORE_INSTANCES};tables={TABLES}"
    );
    (config, flags)
}

impl Host {
    pub fn new(pool_slots: u32) -> Result<Self, Failure> {
        let start = |e: wasmtime::Error| Failure::new(Fault::Limit, format!("{e:#}"));
        if !(1..=256).contains(&pool_slots) {
            return Err(Failure::new(Fault::Invalid, "pool slots must be 1..=256"));
        }
        let (config, flags) = config(pool_slots);
        let engine = Engine::new(&config).map_err(start)?;
        let mut linker = Linker::new(&engine);
        v1::http::add_to_linker::<_, HasSelf<State>>(&mut linker, |s| s).map_err(start)?;
        v2::http::add_to_linker::<_, HasSelf<State>>(&mut linker, |s| s).map_err(start)?;
        let ticker = Arc::new(Ticker {
            state: Mutex::default(),
            wake: Condvar::new(),
        });
        let (worker, clock) = (ticker.clone(), engine.clone());
        let thread = std::thread::Builder::new()
            .name("velvet-epoch".into())
            .spawn(move || worker.run(&clock))
            .map_err(|e| Failure::new(Fault::Limit, format!("epoch thread: {e}")))?;
        Ok(Self(Arc::new(Inner {
            engine,
            linker,
            flags,
            ticker,
            thread: Some(thread),
        })))
    }

    /// Everything that decides what a component compiles to, as length-prefixed
    /// fields: Wasmtime version, target, engine flags, compatibility digest.
    pub fn identity(&self) -> Vec<u8> {
        struct Sink(Sha256);
        impl std::hash::Hasher for Sink {
            fn write(&mut self, bytes: &[u8]) {
                self.0.update(bytes);
            }
            fn finish(&self) -> u64 {
                0
            }
        }
        let mut sink = Sink(Sha256::new());
        std::hash::Hash::hash(&self.0.engine.precompile_compatibility_hash(), &mut sink);
        let mut out = Vec::new();
        put_bytes(&mut out, env!("VWH_WASMTIME").as_bytes());
        put_bytes(&mut out, env!("VWH_TARGET").as_bytes());
        put_bytes(&mut out, self.0.flags.as_bytes());
        put_bytes(&mut out, &sink.0.finalize());
        out
    }

    pub fn compile(&self, wasm: &[u8]) -> Result<Vec<u8>, Failure> {
        self.0
            .engine
            .precompile_component(wasm)
            .map_err(|e| Failure::new(Fault::Compile, format!("{e:#}")))
    }

    /// # Safety
    /// `artifact` is native code. It must be exactly what [`Host::compile`]
    /// returned on an engine with this [`Host::identity`]; the embedder proves
    /// that with a MAC before calling.
    pub unsafe fn load(&self, artifact: &[u8]) -> Result<Loaded, Failure> {
        // SAFETY: forwarded to the caller.
        let component = unsafe { Component::deserialize(&self.0.engine, artifact) }
            .map_err(|e| Failure::new(Fault::Load, format!("{e:#}")))?;
        let pre = self
            .0
            .linker
            .instantiate_pre(&component)
            .map_err(|e| Failure::new(Fault::Link, format!("{e:#}")))?;
        Ok(Loaded {
            pre,
            host: self.0.clone(),
        })
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        lock(&self.ticker.state).stopped = true;
        self.ticker.wake.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP import
// ---------------------------------------------------------------------------

/// The one value in flight between a suspended guest and the embedder.
#[derive(Default)]
struct Mailbox {
    request: Option<Vec<u8>>,
    response: Option<Vec<u8>>,
}

struct State {
    limits: StoreLimits,
    mailbox: Arc<Mutex<Mailbox>>,
}

impl State {
    async fn exchange(&self, request: Vec<u8>) -> Vec<u8> {
        lock(&self.mailbox).request = Some(request);
        std::future::poll_fn(|_| match lock(&self.mailbox).response.take() {
            Some(response) => Poll::Ready(response),
            None => Poll::Pending,
        })
        .await
    }
}

/// A response frame is `result<response, string>`; a frame that does not decode
/// is the embedder's bug, reported to the guest as a failed request.
fn reply<T>(
    frame: &[u8],
    ok: impl FnOnce(&mut Reader<'_>) -> codec::Result<T>,
) -> Result<T, String> {
    let mut r = Reader::new(frame);
    let decoded = (|| {
        let value = if r.flag()? {
            Err(r.string()?)
        } else {
            Ok(ok(&mut r)?)
        };
        r.finish()?;
        Ok::<_, String>(value)
    })();
    decoded.unwrap_or_else(|e| Err(format!("host response: {e}")))
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
}

impl v1::http::Host for State {
    async fn fetch(&mut self, req: v1::http::Request) -> Result<v1::http::Response, String> {
        let mut out = vec![1];
        put_str(&mut out, &req.method);
        put_str(&mut out, &req.url);
        out.extend_from_slice(&(req.headers.len() as u32).to_le_bytes());
        for h in &req.headers {
            put_str(&mut out, &h.name);
            put_str(&mut out, &h.value);
        }
        put_option(&mut out, req.body.as_deref(), put_bytes);
        put_option(&mut out, req.auth_slot.as_deref(), put_str);
        out.extend_from_slice(&req.timeout_ms.to_le_bytes());
        let frame = self.exchange(out).await;
        reply(&frame, |r| {
            Ok(v1::http::Response {
                status: r.u16()?,
                headers: r.list(|r| {
                    Ok(v1::http::Header {
                        name: r.string()?,
                        value: r.string()?,
                    })
                })?,
                body: r.bytes()?,
            })
        })
    }
}

impl v2::http::Host for State {
    async fn fetch(&mut self, req: v2::http::Request) -> Result<v2::http::Response, String> {
        let mut out = vec![2];
        out.extend_from_slice(&(req.method as u32).to_le_bytes());
        put_str(&mut out, &req.url);
        out.extend_from_slice(&(req.headers.len() as u32).to_le_bytes());
        for h in &req.headers {
            put_str(&mut out, &h.name);
            put_str(&mut out, &h.value);
        }
        put_option(&mut out, req.body.as_deref(), put_bytes);
        put_option(&mut out, req.auth_slot.as_deref(), put_str);
        out.extend_from_slice(&req.timeout_ms.to_le_bytes());
        put_option(&mut out, req.conditional.as_ref(), |out, c| {
            put_option(out, c.if_none_match.as_deref(), put_str);
            put_option(out, c.if_modified_since.as_deref(), put_str);
        });
        out.extend_from_slice(&(req.op as u32).to_le_bytes());
        let frame = self.exchange(out).await;
        reply(&frame, |r| {
            Ok(v2::http::Response {
                status: r.u16()?,
                headers: r.list(|r| {
                    Ok(v2::http::Header {
                        name: r.string()?,
                        value: r.string()?,
                    })
                })?,
                body: r.bytes()?,
                etag: r.option(Reader::string)?,
                last_modified: r.option(Reader::string)?,
                not_modified: r.flag()?,
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Calls
// ---------------------------------------------------------------------------

/// A component linked against the host imports. A clone shares the code: every
/// thread that calls a plugin has its own handle.
#[derive(Clone)]
pub struct Loaded {
    pre: wasmtime::component::InstancePre<State>,
    host: Arc<Inner>,
}

pub enum Step {
    /// The export returned: its encoded result.
    Done(Vec<u8>),
    /// The guest waits for this HTTP request (first byte: ABI version).
    NeedHttp(Vec<u8>),
    /// The time slice ran out while the guest was still computing.
    Yielded,
}

type GuestFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, Failure>> + Send>>;

pub struct Call {
    /// `None` once the call returned, failed, or panicked.
    guest: Option<GuestFuture>,
    mailbox: Arc<Mutex<Mailbox>>,
    waiting: bool,
    host: Arc<Inner>,
    pub trap: i32,
}

impl Loaded {
    pub fn call(&self, interface: String, function: String, args: Vec<u8>) -> Call {
        let mailbox = Arc::new(Mutex::new(Mailbox::default()));
        let pre = self.pre.clone();
        let state = State {
            limits: StoreLimitsBuilder::new()
                .memory_size(MAX_MEMORY)
                .memories(1)
                .instances(CORE_INSTANCES as usize)
                .tables(32)
                .table_elements(MAX_TABLE_ELEMENTS)
                .build(),
            mailbox: mailbox.clone(),
        };
        let guest = async move {
            let mut store = Store::new(pre.engine(), state);
            store.limiter(|s| &mut s.limits);
            store.set_hostcall_fuel(LIFT_ALLOWANCE);
            store.set_epoch_deadline(1);
            store.epoch_deadline_async_yield_and_update(1);

            let missing = || {
                Failure::new(
                    Fault::Link,
                    format!("component does not export {interface}#{function}"),
                )
            };
            let instance = pre
                .instantiate_async(&mut store)
                .await
                .map_err(|e| Failure::guest(&e))?;
            let outer = instance.get_export_index(&mut store, None, &interface);
            let index = outer
                .and_then(|i| instance.get_export_index(&mut store, Some(&i), &function))
                .ok_or_else(missing)?;
            let func = instance.get_func(&mut store, index).ok_or_else(missing)?;
            let ty = func.ty(&store);

            let bad = |e: String| Failure::new(Fault::Codec, e);
            let mut reader = Reader::new(&args);
            let params = ty
                .params()
                .map(|(_, t)| codec::decode(&mut reader, &t))
                .collect::<codec::Result<Vec<_>>>()
                .map_err(bad)?;
            reader.finish().map_err(bad)?;
            let mut results = vec![Val::Bool(false); ty.results().len()];
            func.call_async(&mut store, &params, &mut results)
                .await
                .map_err(|e| Failure::guest(&e))?;
            let mut out = Vec::new();
            for (t, value) in ty.results().zip(&results) {
                codec::encode(&mut out, &t, value).map_err(bad)?;
            }
            Ok(out)
        };
        Call {
            guest: Some(Box::pin(guest)),
            mailbox,
            waiting: false,
            host: self.host.clone(),
            trap: -1,
        }
    }
}

impl Call {
    /// Run the guest for at most about `slice` (rounded up to an epoch tick).
    pub fn step(&mut self, slice: Duration) -> Result<Step, Failure> {
        if self.waiting {
            return Err(Failure::new(
                Fault::State,
                "the guest is waiting for a response",
            ));
        }
        // Taken out while it runs: a panic leaves the call finished.
        let mut guest = self
            .guest
            .take()
            .ok_or_else(|| Failure::new(Fault::State, "the call already finished"))?;
        let _active = self.host.ticker.enter();
        let started = Instant::now();
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            match guest.as_mut().poll(&mut cx) {
                Poll::Ready(Ok(result)) => return Ok(Step::Done(result)),
                Poll::Ready(Err(failure)) => {
                    self.trap = failure.trap;
                    return Err(failure);
                }
                Poll::Pending => {}
            }
            let step = if let Some(request) = lock(&self.mailbox).request.take() {
                self.waiting = true;
                Step::NeedHttp(request)
            } else if started.elapsed() >= slice {
                Step::Yielded
            } else {
                // An epoch yield inside the slice: keep going.
                continue;
            };
            self.guest = Some(guest);
            return Ok(step);
        }
    }

    pub fn respond(&mut self, frame: Vec<u8>) -> Result<(), Failure> {
        if !self.waiting {
            return Err(Failure::new(
                Fault::State,
                "the guest is not waiting for a response",
            ));
        }
        lock(&self.mailbox).response = Some(frame);
        self.waiting = false;
        Ok(())
    }
}
