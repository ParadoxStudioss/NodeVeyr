(module
  (import "nv" "player_count" (func $player_count (result i32)))
  ;; ABI 1: a persistent signed 32-bit value. Unknown player count is -1.
  (func (export "run") (param $state i32) (result i32)
    call $player_count))
