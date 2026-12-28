# S3-06: Invoice Document Export (>4 KiB Storage) & Declassified Tax Webhook (M1 Flow Gate)

# 1. Accountant creates and sends an invoice containing sensitive internal_bank_ref
POST {{host}}/api/v1/invoices
Authorization: Token {{accountant_token}}
{
  "invoice_number": "INV-EXP-{{uid}}",
  "customer_name": "Export Client {{uid}}",
  "subtotal_cents": 25000,
  "tax_rate_bps": 800,
  "internal_bank_ref": "PRIVATE-BANK-ROUTING-{{uid}}"
}
HTTP 201
[Captures]
exp_inv_id: jsonpath "$.data.id"

POST {{host}}/api/v1/invoices/{{exp_inv_id}}/send
Authorization: Token {{accountant_token}}
{}
HTTP 200

# 2. Clerk cannot export invoice document -> 403 before Wasm runs
POST {{host}}/api/v1/invoices/{{exp_inv_id}}/export
Authorization: Token {{clerk_token}}
{}
HTTP 403
[Asserts]
jsonpath "$.errors.role[0]" == "forbidden"

# 3. Accountant exports >4 KiB invoice document snapshot into tenant Storage
POST {{host}}/api/v1/invoices/{{exp_inv_id}}/export
Authorization: Token {{accountant_token}}
{
  "notes_blob": "{{invoice_doc_padding}}"
}
HTTP 201
[Asserts]
jsonpath "$.data.url" == "/api/v1/invoices/{{exp_inv_id}}/document"
jsonpath "$.data.bytes" >= 5000

# 4. Accountant fetches exported >4 KiB invoice document intact (without private bank ref)
GET {{host}}/api/v1/invoices/{{exp_inv_id}}/document
Authorization: Token {{accountant_token}}
HTTP 200
[Asserts]
jsonpath "$.data.invoice_number" == "INV-EXP-{{uid}}"
jsonpath "$.data.bytes" >= 5000
jsonpath "$.data.internal_bank_ref" not exists

# 5. Accountant triggers declassified tax webhook -> host strips internal_bank_ref and dispatches
POST {{host}}/api/v1/invoices/{{exp_inv_id}}/notify-tax
Authorization: Token {{accountant_token}}
{}
HTTP 200
[Asserts]
jsonpath "$.data.invoice_number" == "INV-EXP-{{uid}}"
jsonpath "$.data.webhook_dispatched" == true
jsonpath "$.data.internal_bank_ref" not exists
