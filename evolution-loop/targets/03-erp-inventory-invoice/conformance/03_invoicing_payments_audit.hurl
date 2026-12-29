# S3-05: Crater Invoicing, Integer-Cent Tax, Partial Payments & Tamper-Evident Audit

# 1. Clerk cannot create invoices -> 403 before Wasm runs
POST {{host}}/api/v1/invoices
Authorization: Token {{clerk_token}}
{
  "invoice_number": "INV-DENIED-{{uid}}",
  "customer_name": "Denied Co",
  "subtotal_cents": 1000,
  "tax_rate_bps": 1000
}
HTTP 403
[Asserts]
jsonpath "$.errors.role[0]" == "forbidden"

# 2. Accountant creates Draft Invoice ($100.00 subtotal + 10.00% tax = $110.00 total)
POST {{host}}/api/v1/invoices
Authorization: Token {{accountant_token}}
{
  "invoice_number": "INV-{{uid}}-1",
  "customer_name": "Acme Corp {{uid}}",
  "subtotal_cents": 10000,
  "tax_rate_bps": 1000,
  "internal_bank_ref": "SECRET-IBAN-{{uid}}"
}
HTTP 201
[Captures]
inv_id: jsonpath "$.data.id"
[Asserts]
jsonpath "$.data.status" == "DRAFT"
jsonpath "$.data.paid_status" == "UNPAID"
jsonpath "$.data.subtotal_cents" == 10000
jsonpath "$.data.tax_cents" == 1000
jsonpath "$.data.total_cents" == 11000
jsonpath "$.data.due_amount_cents" == 11000

# 3. Payment against DRAFT invoice rejected -> 409 Conflict
POST {{host}}/api/v1/payments
Authorization: Token {{accountant_token}}
{
  "invoice_id": "{{inv_id}}",
  "amount_cents": 1000
}
HTTP 409

# 4. Accountant sends invoice -> status=SENT
POST {{host}}/api/v1/invoices/{{inv_id}}/send
Authorization: Token {{accountant_token}}
{}
HTTP 200
[Asserts]
jsonpath "$.data.status" == "SENT"
jsonpath "$.data.paid_status" == "UNPAID"

# 5. Overpayment rejected -> 422
POST {{host}}/api/v1/payments
Authorization: Token {{accountant_token}}
{
  "invoice_id": "{{inv_id}}",
  "amount_cents": 99999
}
HTTP 422

# 6. Partial payment ($40.00) -> atomically records payment, reduces due to 7000, PARTIALLY_PAID
POST {{host}}/api/v1/payments
Authorization: Token {{accountant_token}}
{
  "invoice_id": "{{inv_id}}",
  "amount_cents": 4000
}
HTTP 201
[Asserts]
jsonpath "$.data.amount_cents" == 4000
jsonpath "$.invoice.due_amount_cents" == 7000
jsonpath "$.invoice.paid_status" == "PARTIALLY_PAID"

# 7. Final payment ($70.00) -> due=0, paid_status=PAID, status=COMPLETED
POST {{host}}/api/v1/payments
Authorization: Token {{accountant_token}}
{
  "invoice_id": "{{inv_id}}",
  "amount_cents": 7000
}
HTTP 201
[Asserts]
jsonpath "$.invoice.due_amount_cents" == 0
jsonpath "$.invoice.paid_status" == "PAID"
jsonpath "$.invoice.status" == "COMPLETED"

# 8. Paid invoice cannot be voided -> 409 Conflict
POST {{host}}/api/v1/invoices/{{inv_id}}/void
Authorization: Token {{accountant_token}}
{}
HTTP 409

# 9. Unpaid sent invoice can be voided -> status=VOID
POST {{host}}/api/v1/invoices
Authorization: Token {{accountant_token}}
{
  "invoice_number": "INV-{{uid}}-2",
  "customer_name": "Voidable LLC",
  "subtotal_cents": 5000,
  "tax_rate_bps": 500
}
HTTP 201
[Captures]
inv2_id: jsonpath "$.data.id"

POST {{host}}/api/v1/invoices/{{inv2_id}}/send
Authorization: Token {{accountant_token}}
{}
HTTP 200

POST {{host}}/api/v1/invoices/{{inv2_id}}/void
Authorization: Token {{accountant_token}}
{}
HTTP 200
[Asserts]
jsonpath "$.data.status" == "VOID"

# 10. Verify immutable financial audit log recorded payments & void
GET {{host}}/api/v1/audit
Authorization: Token {{accountant_token}}
HTTP 200
[Asserts]
jsonpath "$.data" isList
jsonpath "$.data" count >= 3
