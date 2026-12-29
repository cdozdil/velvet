;; A hostile guest: each export breaks one rule of the sandbox.
(component
  (core module $m
    (memory (export "mem") 1)
    ;; `i32.load` past the end of memory. Wasmtime elides the bounds check and
    ;; relies on the guard pages, so this one is a real SIGSEGV.
    (func (export "load") (param i32) (result i32) (i32.load (local.get 0)))
    (func (export "unreachable") unreachable)
    (func (export "divide") (param i32 i32) (result i32)
      (i32.div_u (local.get 0) (local.get 1)))
    (func $recurse (export "recurse") (param i32) (result i32)
      (i32.add (i32.const 1) (call $recurse (i32.add (local.get 0) (i32.const 1)))))
    (func (export "grow") (param i32) (result i32) (memory.grow (local.get 0)))
    (func (export "spin") (loop $again (br $again)))
    ;; Returns a string of `len` bytes: (ptr, len) stored at address 0.
    (func (export "text") (param $len i32) (result i32)
      (drop (memory.grow (i32.const 1600)))
      (memory.fill (i32.const 16) (i32.const 97) (local.get $len))
      (i32.store (i32.const 0) (i32.const 16))
      (i32.store (i32.const 4) (local.get $len))
      (i32.const 0)))
  (core instance $i (instantiate $m))
  (func $load (param "at" u32) (result u32) (canon lift (core func $i "load")))
  (func $unreachable (canon lift (core func $i "unreachable")))
  (func $divide (param "a" u32) (param "b" u32) (result u32) (canon lift (core func $i "divide")))
  (func $recurse (param "n" u32) (result u32) (canon lift (core func $i "recurse")))
  (func $grow (param "pages" u32) (result s32) (canon lift (core func $i "grow")))
  (func $spin (canon lift (core func $i "spin")))
  (func $text (param "len" u32) (result string)
    (canon lift (core func $i "text") (memory (core memory $i "mem")) string-encoding=utf8))
  (instance $probe
    (export "load" (func $load))
    (export "unreachable" (func $unreachable))
    (export "divide" (func $divide))
    (export "recurse" (func $recurse))
    (export "grow" (func $grow))
    (export "spin" (func $spin))
    (export "text" (func $text)))
  (export "velvet:fixture/misbehave" (instance $probe)))
