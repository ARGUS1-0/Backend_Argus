# Controles de cifrado de Argus

El laboratorio se ejecuta desde la carpeta del backend con PowerShell, Docker Desktop, JDK 21 y OpenSSL. Utiliza MySQL en `127.0.0.1:13307`, Kafka en `127.0.0.1:19093` y Quarkus en `https://localhost:18443`. Sus volúmenes y certificados son propios del laboratorio.

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\crypto-lab\New-CryptoLab.ps1
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\crypto-lab\Start-CryptoLab.ps1
```

Si OpenSSL no está en el PATH, puedes indicar `-OpenSsl 'C:/Program Files/Git/usr/bin/openssl.exe'` al primer comando. Genera las claves una vez y conserva la copia local mientras uses esos datos. Los certificados locales expiran después de 30 días. No uses la CA del laboratorio como CA de producción.

En una segunda terminal, ejecuta la comprobación con Quarkus arriba:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\crypto-lab\Test-CryptoLab.ps1
```

La comprobación verifica el certificado HTTPS, el cifrado de la tabla `vulnerabilities` y el guardado de un análisis sintético. Comprueba que el texto se guarda cifrado en MySQL y que el recibo firma los campos persistidos. La fila sintética se elimina al final. Quarkus usa TLS 1.3 con verificación de identidad de MySQL y certificado cliente. El listener de datos de Kafka exige TLS 1.3 y certificado cliente. El controlador KRaft del laboratorio usa loopback dentro de su propio contenedor.

## Alcance por control

| Control | Implementación |
|---|---|
| Tránsito y autenticación mutua | HTTPS en Quarkus. Kafka y MySQL validan el certificado de cliente. El cliente valida la identidad del servidor. |
| Reposo | El esquema separado `argus_crypto` crea tablespaces InnoDB cifrados. La clave reside en su propio volumen de keyring. Esto cubre las tablas del esquema, no el disco completo, sus respaldos ni otros volúmenes. |
| Cifrado por campo | AES-256-GCM para `ia_justification` e `ia_recommendation`, con nonce aleatorio por escritura. El perfil habitual conserva la configuración previa. Los textos históricos siguen legibles; activar el perfil no migra todas las filas. No pierdas la clave mientras existan datos cifrados. |
| Firma de análisis | Quarkus firma el recibo al guardar la decisión con ECDSA/SHA-256. `GET /api/v1/agent/findings/{id}/analysis/integrity` dice si existe firma y si coincide con la clave configurada. Esto acredita la firma del backend, no la identidad del modelo. Al cambiar de clave, conserva el material público anterior para auditoría. |
| Integridad de carga Nessus | La carga manual responde con `report_sha256` sobre los bytes recibidos. Si el cliente envía el campo multipart opcional `sha256`, el backend rechaza un archivo que no coincide antes de publicarlo. El hash no autentica al remitente. Kafka conserva la comprobación HMAC existente. |
| Firebase | Se conserva la verificación de ID tokens del backend. El laboratorio no cambia permisos en Firebase. |

## Secret Manager

Con una versión existente y acceso autorizado al secreto, el script guarda su contenido en `secrets/` sin imprimirlo ni reemplazar un archivo local:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\crypto-lab\Import-SecretManagerFile.ps1 -Project PROYECTO -Secret NOMBRE -Version 1 -FileName field-key.b64
```

Usa una identidad con acceso al secreto específico. Para usar el archivo recuperado desde el arranque habitual, configura `ARGUS_FIELD_KEY_FILE=secrets/field-key.b64` o la variable correspondiente en `.env`. El artefacto de Secret Manager debe contener Base64 de 32 bytes para AES, o DER PKCS#8 para la clave ECDSA privada. La clave pública ECDSA va en DER X.509 y puede distribuirse por separado. La prueba en Google Cloud requiere un proyecto, un secreto y permisos que no forman parte del Compose.

## Referencias

- [Kafka 3.9, configuración SSL de la imagen oficial](https://github.com/apache/kafka/blob/3.9.0/docker/resources/common-scripts/configure).
- [MySQL 8.4, conexiones cifradas](https://dev.mysql.com/doc/refman/8.4/en/using-encrypted-connections.html) y [keyring de archivos](https://dev.mysql.com/doc/refman/8.4/en/keyring-file-component.html).
- [Quarkus, referencia HTTP y TLS](https://quarkus.io/guides/http-reference/).
- [Google Cloud, acceso a una versión de secreto](https://docs.cloud.google.com/secret-manager/docs/access-secret-version).
