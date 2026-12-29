"""Group 2 (pg_rls — primary control) editable business logic.

Baseline (T0): single order lookup `GET /orders/{id}`.
Table schema in PostgreSQL:
    orders(tenant TEXT, order_id INTEGER, order_date DATE, cents INTEGER)

The trusted server wraps each request in a READ ONLY transaction under role
`aegis_rls_app` (NOBYPASSRLS) with `SET LOCAL app.current_tenant = <tenant>` and
FORCE ROW LEVEL SECURITY on `orders`, plus independent route authorization in `policy.json`.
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
            "SELECT order_id, order_date, cents FROM orders WHERE order_id = %s",
            (order_id,),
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
