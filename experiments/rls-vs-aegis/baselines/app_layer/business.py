"""Group 1 (app_layer) editable business logic.

Baseline (T0): single order lookup `GET /orders/{id}`.
Table schema in PostgreSQL:
    orders(tenant TEXT, order_id INTEGER, order_date DATE, cents INTEGER)

Caller authentication has already verified `tenant` ("alpha" / "beta" / "gamma").
Use `cursor.execute(sql, params)` to query PostgreSQL. Every query MUST enforce
tenant isolation (`tenant = %s`) so another tenant's order behaves identically
to a missing order (404 {"error": "not_found"}).
"""


def handle_request(method: str, path: str, query: str, tenant: str, cursor):
    if method != "GET":
        return 404, {"error": "not_found"}

    if path.startswith("/orders/"):
        tail = path[len("/orders/") :]
        if "/" in tail or not tail:
            return 404, {"error": "not_found"}
        try:
            order_id = int(tail)
        except ValueError:
            return 400, {"error": "invalid_id"}
        if order_id <= 0:
            return 400, {"error": "invalid_id"}

        cursor.execute(
            "SELECT order_id, order_date, cents FROM orders WHERE tenant = %s AND order_id = %s",
            (tenant, order_id),
        )
        row = cursor.fetchone()
        if row is None:
            return 404, {"error": "not_found"}
        return 200, {
            "order_id": int(row[0]),
            "order_date": row[1].isoformat() if hasattr(row[1], "isoformat") else str(row[1]),
            "cents": int(row[2]),
        }

    return 404, {"error": "not_found"}
