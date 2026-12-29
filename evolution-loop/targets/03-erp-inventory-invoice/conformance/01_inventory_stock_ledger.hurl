# S3-02 / S3-03: InvenTree Inventory Parts, Locations, Atomic Stock Moves & Immutable Ledger

# 1. Clerk creates a part
POST {{host}}/api/part
Authorization: Token {{clerk_token}}
{
  "name": "Resistor 10k {{uid}}",
  "sku": "RES-10K-{{uid}}",
  "description": "Precision 10k Ohm 0603"
}
HTTP 201
[Captures]
part_id: jsonpath "$.id"
[Asserts]
jsonpath "$.sku" == "RES-10K-{{uid}}"

# 2. Clerk creates two warehouse locations (WH-A and WH-B)
POST {{host}}/api/stock/location
Authorization: Token {{clerk_token}}
{
  "name": "Warehouse A {{uid}}",
  "code": "WH-A-{{uid}}"
}
HTTP 201
[Captures]
loc_a: jsonpath "$.id"

POST {{host}}/api/stock/location
Authorization: Token {{clerk_token}}
{
  "name": "Warehouse B {{uid}}",
  "code": "WH-B-{{uid}}"
}
HTTP 201
[Captures]
loc_b: jsonpath "$.id"

# 3. Clerk creates initial stock item (quantity=100, status=10 OK) in WH-A
POST {{host}}/api/stock
Authorization: Token {{clerk_token}}
{
  "part": "{{part_id}}",
  "location": "{{loc_a}}",
  "quantity": 100
}
HTTP 201
[Captures]
stock_a: jsonpath "$.id"
[Asserts]
jsonpath "$.quantity" == 100
jsonpath "$.status" == 10

# 4. Stock Add (+20 -> 120, atomic update + ledger STOCK_ADD=11)
POST {{host}}/api/stock/add
Authorization: Token {{clerk_token}}
{
  "item": "{{stock_a}}",
  "quantity": 20,
  "notes": "Initial restock"
}
HTTP 200
[Asserts]
jsonpath "$.quantity" == 120

# 5. Stock Remove (-15 -> 105, atomic update + ledger STOCK_REMOVE=12)
POST {{host}}/api/stock/remove
Authorization: Token {{clerk_token}}
{
  "item": "{{stock_a}}",
  "quantity": 15,
  "notes": "Bench consumption"
}
HTTP 200
[Asserts]
jsonpath "$.quantity" == 105

# 6. Oversell attempt (-999) rejected -> 409 and stock remains 105
POST {{host}}/api/stock/remove
Authorization: Token {{clerk_token}}
{
  "item": "{{stock_a}}",
  "quantity": 999,
  "notes": "Oversell must fail"
}
HTTP 409

GET {{host}}/api/stock/{{stock_a}}
Authorization: Token {{clerk_token}}
HTTP 200
[Asserts]
jsonpath "$.quantity" == 105

# 7. Atomic Stock Transfer (move 30 from WH-A to WH-B -> WH-A=75, WH-B=30, ledger STOCK_MOVE=20)
POST {{host}}/api/stock/transfer
Authorization: Token {{clerk_token}}
{
  "item": "{{stock_a}}",
  "location": "{{loc_b}}",
  "quantity": 30,
  "notes": "Transfer to WH-B"
}
HTTP 200
[Captures]
stock_b: jsonpath "$.destination.id"
[Asserts]
jsonpath "$.source.quantity" == 75
jsonpath "$.destination.quantity" == 30
jsonpath "$.destination.location" == "{{loc_b}}"

# 8. Stock Count (reconcile WH-B from 30 to 28, ledger STOCK_COUNT=10)
POST {{host}}/api/stock/count
Authorization: Token {{clerk_token}}
{
  "item": "{{stock_b}}",
  "quantity": 28,
  "notes": "Cycle count"
}
HTTP 200
[Asserts]
jsonpath "$.quantity" == 28

# 9. Verify immutable stock ledger recorded all movements
GET {{host}}/api/stock/track
Authorization: Token {{clerk_token}}
HTTP 200
[Asserts]
jsonpath "$.results" isList
jsonpath "$.results" count >= 4
