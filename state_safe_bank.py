"""
Solución de Aseguramiento de Integridad de Datos para State Safe Bank
Autor: MArlon Muñoz
Descripción: Implementación de SHA-256 y RSA para firma y verificación de transacciones financieras.
"""

import json
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature

def generar_par_claves():
    """Genera un par de claves RSA de 2048 bits."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()
    return private_key, public_key

def firmar_transaccion(datos_transaccion: dict, private_key):
    """
    Convierte los datos a JSON, calcula su hash SHA-256 y lo firma con la clave privada.
    """
    # 1. Serializar datos a bytes
    datos_bytes = json.dumps(datos_transaccion, sort_keys=True).encode('utf-8')
    
    # 2. Firmar el hash de los datos
    firma = private_key.sign(
        datos_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return datos_bytes, firma

def verificar_integridad(datos_bytes: bytes, firma: bytes, public_key):
    """
    Verifica que los datos no hayan sido alterados y que la firma sea válida.
    """
    try:
        public_key.verify(
            firma,
            datos_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True, "Éxito: La firma es válida. Los datos son íntegros y auténticos."
    except InvalidSignature:
        return False, "ERROR CRÍTICO: Firma inválida. Los datos han sido alterados o la clave es incorrecta."

# --- BLOQUE DE EJECUCIÓN Y PRUEBAS ---
if __name__ == "__main__":
    print("--- SISTEMA DE SEGURIDAD STATE SAFE BANK ---\n")
    
    # 1. Generar claves (Simulando el sistema del banco)
    print("[1] Generando par de claves RSA (2048 bits)...")
    clave_privada, clave_publica = generar_par_claves()
    print("    Claves generadas exitosamente.\n")

    # 2. Datos originales de la transacción
    transaccion_original = {
        "id_transaccion": "TXN-998877",
        "cuenta_origen": "4532-XXXX-XXXX-1122",
        "cuenta_destino": "8899-XXXX-XXXX-3344",
        "monto": 15000.50,
        "moneda": "USD"
    }
    
    print("[2] Firmando transacción original...")
    datos_bytes, firma_digital = firmar_transaccion(transaccion_original, clave_privada)
    print("    Transacción firmada con SHA-256 y RSA.\n")

    # 3. Verificación Exitosa (Escenario Normal)
    print("[3] Verificando integridad de la transacción original...")
    es_valido, mensaje = verificar_integridad(datos_bytes, firma_digital, clave_publica)
    print(f"    Resultado: {mensaje}\n")

    # 4. Simulación de Ataque (Alteración de datos en tránsito)
    print("[4] SIMULACIÓN DE ATAQUE: Alterando el monto de la transacción...")
    transaccion_alterada = transaccion_original.copy()
    transaccion_alterada["monto"] = 999999.00 # El atacante cambia el monto
    datos_alterados_bytes = json.dumps(transaccion_alterada, sort_keys=True).encode('utf-8')
    
    print("[5] Intentando verificar la transacción alterada con la firma original...")
    es_valido, mensaje = verificar_integridad(datos_alterados_bytes, firma_digital, clave_publica)
    print(f"    Resultado: {mensaje}")
    print("\n--- PROCESO FINALIZADO ---")