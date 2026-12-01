import ipaddress
import sqlite3
import subprocess
from flask import Flask, abort, request

app = Flask(__name__)

# Remediación 1: Consultas parametrizadas contra SQL Injection (CWE-89)
@app.route("/usuario")
def obtener_usuario():
    username = request.args.get("username", "")
    with sqlite3.connect("usuarios.db") as conn:
        cursor = conn.cursor()
        query = "SELECT * FROM users WHERE username = ?"
        cursor.execute(query, (username,))
        return str(cursor.fetchall())

# Remediación 2: Validación de IP y shell=False contra Command Injection (CWE-78)
@app.route("/ping")
def hacer_ping():
    ip = request.args.get("ip", "")
    try:
        ip_valida = str(ipaddress.ip_address(ip))
    except ValueError:
        abort(400, description="Dirección IP no válida")

    resultado = subprocess.check_output(["ping", "-c", "1", ip_valida], shell=False)
    return resultado

# Remediación 3: Desactivar modo debug en producción (CWE-215)
if __name__ == "__main__":
    app.run(debug=False)
