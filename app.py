"""
Servidor JWT + State Safe Bank
Integra autenticación JWT con firma digital RSA/SHA-256.
"""
import json
import jwt
import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

SECRET_KEY = "cambiar-en-produccion-por-variable-de-entorno"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

USERS = {
    "admin": {"password": "bankpass", "role": "admin"},
    "user":  {"password": "bankpass", "role": "user"}
}

from state_safe_bank import generar_par_claves, firmar_transaccion, verificar_integridad

clave_privada, clave_publica = generar_par_claves()
transaccion = {
    "id_transaccion": "TXN-998877",
    "cuenta_origen": "4532-XXXX-XXXX-1122",
    "cuenta_destino": "8899-XXXX-XXXX-3344",
    "monto": 15000.50,
    "moneda": "USD"
}

class JWTBankHandler(BaseHTTPRequestHandler):

    def _set_headers(self, status=200, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()

    def do_OPTIONS(self):
        self._set_headers(204)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/login":
            self._handle_login()
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({"detail": "Ruta no encontrada"}).encode())

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/verificar":
            self._handle_verify()
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({"detail": "Ruta no encontrada"}).encode())

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(length)) if length else {}

    def _get_token_user(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        try:
            payload = jwt.decode(auth[7:], SECRET_KEY, algorithms=[ALGORITHM])
            return payload
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None

    def _handle_login(self):
        body = self._read_body()
        username = body.get("username", "")
        password = body.get("password", "")

        user = USERS.get(username)
        if not user or user["password"] != password:
            self._set_headers(401)
            self.wfile.write(json.dumps({"detail": "Credenciales inválidas"}).encode())
            return

        exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        payload = {
            "sub": username,
            "role": user["role"],
            "exp": exp
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

        self._set_headers()
        self.wfile.write(json.dumps({
            "access_token": token,
            "token_type": "bearer",
            "role": user["role"],
            "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60
        }).encode())

    def _handle_verify(self):
        token_user = self._get_token_user()
        if not token_user:
            self._set_headers(401)
            self.wfile.write(json.dumps({"detail": "Token inválido o expirado"}).encode())
            return

        datos_bytes, firma = firmar_transaccion(transaccion, clave_privada)
        valido, msg = verificar_integridad(datos_bytes, firma, clave_publica)

        self._set_headers()
        self.wfile.write(json.dumps({
            "transaccion": transaccion,
            "firma_valida": valido,
            "mensaje": msg,
            "usuario": token_user["sub"],
            "rol": token_user["role"]
        }, indent=2).encode())

if __name__ == "__main__":
    port = 8000
    print(f"Servidor JWT + State Safe Bank corriendo en http://localhost:{port}")
    print("Endpoints:")
    print("  POST /login     — Autenticación JWT")
    print("  GET  /verificar — Verificar transacción (requiere token)")
    print("\nCredenciales: admin/bankpass, user/bankpass")
    HTTPServer(("0.0.0.0", port), JWTBankHandler).serve_forever()
