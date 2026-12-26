from flask import Flask, request, jsonify
from pathlib import Path
import sqlite3

app = Flask(__name__)
BASE_DIR = Path(__file__).resolve().parent
DB = str(BASE_DIR / "sqlmap_local_lab.db")

def init_db():
    with sqlite3.connect(DB) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT)")
        conn.executemany("INSERT OR IGNORE INTO items VALUES (?, ?)", [
            (1, "Laptop"),
            (2, "Mouse"),
            (3, "Keyboard")
        ])

@app.get("/item")
def item():
    """Endpoint an toàn sử dụng truy vấn tham số hóa."""
    item_id = request.args.get("id", "1")
    with sqlite3.connect(DB) as conn:
        rows = conn.execute("SELECT id, name FROM items WHERE id = ?", (item_id,)).fetchall()
    return jsonify(rows)

@app.get("/vuln_item")
def vuln_item():
    """Endpoint mô phỏng lỗ hổng SQL Injection phục vụ thực nghiệm đối chứng."""
    item_id = request.args.get("id", "1")
    try:
        with sqlite3.connect(DB) as conn:
            query = f"SELECT id, name FROM items WHERE id = {item_id}"
            rows = conn.execute(query).fetchall()
        return jsonify(rows)
    except sqlite3.Error as err:
        return jsonify({"error": str(err)}), 500

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, use_reloader=False)