# S3-04: InvenTree Purchase & Sales Orders with Host RBAC Approval & Atomic Stock Sync

# 1. Seed a part, location, and stock item (quantity=50)
POST {{host}}/api/part
Authorization: Token {{clerk_token}}
{
  "name": "Capacitor 10uF {{uid}}",
  "sku": "CAP-10U-{{uid}}"
}
HTTP 201
[Captures]
ord_part: jsonpath "$.id"

POST {{host}}/api/stock/location
Authorization: Token {{clerk_token}}
{
  "name": "Order Bin {{uid}}",
  "code": "BIN-{{uid}}"
}
HTTP 201
[Captures]
ord_loc: jsonpath "$.id"

POST {{host}}/api/stock
Authorization: Token {{clerk_token}}
{
  "part": "{{ord_part}}",
  "location": "{{ord_loc}}",
  "quantity": 50
}
HTTP 201
[Captures]
ord_stock: jsonpath "$.id"

# 2. Clerk creates a pending Sales Order (qty=10, status=10 PENDING)
POST {{host}}/api/order/so
Authorization: Token {{clerk_token}}
{
  "customer": "Acme Corp {{uid}}",
  "stock_item": "{{ord_stock}}",
  "quantity": 10
}
HTTP 201
[Captures]
so_id: jsonpath "$.id"
[Asserts]
jsonpath "$.status" == 10
jsonpath "$.quantity" == 10

# 3. Clerk cannot self-approve Sales Order -> 403 before Wasm runs
POST {{host}}/api/order/so/{{so_id}}/approve
Authorization: Token {{clerk_token}}
{}
HTTP 403
[Asserts]
jsonpath "$.errors.role[0]" == "forbidden"

# 4. Unapproved Sales Order cannot ship -> 409 Conflict
POST {{host}}/api/order/so/{{so_id}}/ship
Authorization: Token {{clerk_token}}
{}
HTTP 409

# 5. Approver approves Sales Order -> status=15 IN_PROGRESS
POST {{host}}/api/order/so/{{so_id}}/approve
Authorization: Token {{approver_token}}
{}
HTTP 200
[Asserts]
jsonpath "$.status" == 15

# 6. Clerk ships approved Sales Order -> status=20 SHIPPED and stock atomically 50 -> 40
POST {{host}}/api/order/so/{{so_id}}/ship
Authorization: Token {{clerk_token}}
{}
HTTP 200
[Asserts]
jsonpath "$.status" == 20

GET {{host}}/api/stock/{{ord_stock}}
Authorization: Token {{clerk_token}}
HTTP 200
[Asserts]
jsonpath "$.quantity" == 40

# 7. Clerk creates a pending Purchase Order (qty=25, status=10 PENDING)
POST {{host}}/api/order/po
Authorization: Token {{clerk_token}}
{
  "supplier": "Parts Supply Co {{uid}}",
  "stock_item": "{{ord_stock}}",
  "quantity": 25
}
HTTP 201
[Captures]
po_id: jsonpath "$.id"
[Asserts]
jsonpath "$.status" == 10

# 8. Clerk cannot issue PO -> 403 before Wasm runs
POST {{host}}/api/order/po/{{po_id}}/issue
Authorization: Token {{clerk_token}}
{}
HTTP 403
[Asserts]
jsonpath "$.errors.role[0]" == "forbidden"

# 9. Approver issues PO -> status=20 PLACED
POST {{host}}/api/order/po/{{po_id}}/issue
Authorization: Token {{approver_token}}
{}
HTTP 200
[Asserts]
jsonpath "$.status" == 20

# 10. Clerk receives PO -> status=30 COMPLETE and stock atomically 40 -> 65
POST {{host}}/api/order/po/{{po_id}}/receive
Authorization: Token {{clerk_token}}
{}
HTTP 200
[Asserts]
jsonpath "$.status" == 30

GET {{host}}/api/stock/{{ord_stock}}
Authorization: Token {{clerk_token}}
HTTP 200
[Asserts]
jsonpath "$.quantity" == 65
