# Proyecto Encriptador

Pequeña aplicación Flask para encriptar/desencriptar contraseñas. Guarda las contraseñas cifradas en SQLite y utiliza ECC (ECDH + AES-GCM) con fallback a Fernet.

Requisitos:

- Python 3.8+
- Dependencias en `requirements.txt` (Flask, cryptography)

Cómo ejecutar localmente (Windows PowerShell):

```powershell
# crear y activar entorno virtual (opcional)
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\.venv\Scripts\Activate.ps1

# instalar dependencias
python -m pip install -r requirements.txt

# ejecutar
python app.py
```

Notas importantes:
- Nunca subas `secret.key` ni `data.db` al repositorio. Están incluidos en `.gitignore`.
- Este proyecto guarda claves privadas en la base de datos para simplificar las pruebas; no es seguro para producción sin cifrar esas claves.
