INSERT INTO watch_progress (
    media_id, kind, title, season, episode, position_secs, duration_secs,
    percent, watched, last_played, timer_stopped, viewer_id
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
ON CONFLICT (viewer_id, media_id, season, episode) DO UPDATE SET
    kind = excluded.kind,
    title = excluded.title,
    position_secs = excluded.position_secs,
    duration_secs = excluded.duration_secs,
    percent = excluded.percent,
    watched = excluded.watched,
    timer_stopped = excluded.timer_stopped,
    last_played = excluded.last_played
WHERE watch_progress.last_played <= excluded.last_played
  AND (
    watch_progress.kind != excluded.kind OR watch_progress.title != excluded.title OR
    watch_progress.position_secs != excluded.position_secs OR
    watch_progress.duration_secs IS NOT excluded.duration_secs OR
    watch_progress.percent != excluded.percent OR watch_progress.watched != excluded.watched OR
    watch_progress.timer_stopped != excluded.timer_stopped OR
    watch_progress.last_played != excluded.last_played
  )
