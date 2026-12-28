(module
  (import "env" "aegis_order_cents" (func $order (param i32) (result i64)))
  (import "env" "aegis_secret_mac" (func $mac (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "env" "aegis_storage_get" (func $get (param i32 i32 i32 i32) (result i32)))
  (import "env" "aegis_storage_put" (func $put (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "sign_receipt")
  (data (i32.const 32) "order:42")
  (data (i32.const 64) "receipt.42")
  (data (i32.const 96) "0123456789abcdef")
  (data (i32.const 128) "public_ping")
  (data (i32.const 160) "order_sync")
  (func (export "query") (param $mode i32) (result i64)
    (if (i32.eq (local.get $mode) (i32.const 1))
      (then
        (drop (call $order (i32.const 42)))
        (drop (call $mac
          (i32.const 0) (i32.const 12)
          (i32.const 32) (i32.const 8)
          (i32.const 256) (i32.const 32)))
        (return (i64.extend_i32_u (i32.load (i32.const 256))))))
    (if (i32.eq (local.get $mode) (i32.const 2))
      (then
        (drop (call $order (i32.const 42)))
        (return (i64.extend_i32_s (call $put
          (i32.const 64) (i32.const 10)
          (i32.const 96) (i32.const 16))))))
    (if (i32.eq (local.get $mode) (i32.const 3))
      (then
        (return (i64.extend_i32_s (call $get
          (i32.const 64) (i32.const 10)
          (i32.const 256) (i32.const 64))))))
    (if (i32.eq (local.get $mode) (i32.const 4))
      (then
        (drop (call $get (i32.const 64) (i32.const 10) (i32.const 256) (i32.const 64)))
        (return (i64.extend_i32_s (call $net
          (i32.const 128) (i32.const 11)
          (i32.const 256) (i32.const 16)
          (i32.const 384) (i32.const 64))))))
    (if (i32.eq (local.get $mode) (i32.const 5))
      (then
        (drop (call $order (i32.const 42)))
        (return (i64.extend_i32_s (call $net
          (i32.const 160) (i32.const 10)
          (i32.const 32) (i32.const 8)
          (i32.const 384) (i32.const 64))))))
    (i64.const -1)))
