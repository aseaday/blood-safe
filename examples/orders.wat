(module
  (import "env" "aegis_order_cents" (func $read (param i32) (result i64)))
  (func (export "query") (param i32) (result i64)
    (call $read (local.get 0))))
