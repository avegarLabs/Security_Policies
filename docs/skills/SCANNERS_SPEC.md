# SCANNERS_SPEC.md — Especificación Técnica de Scanners

> Referencia SQL completa para todos los checks de cada scanner.
> Usar al implementar o modificar scanners con asistencia de IA.

---

## 1. SSLScanner — Cifrado en tránsito

**Clase:** `SSLScanner`  
**Motores:** PostgreSQL, MySQL  
**Categoría:** `Category.SSL`

### PostgreSQL

```sql
-- Check: SSL habilitado
SHOW ssl;
-- PASS si: ssl = 'on'
-- FAIL CRITICAL si: ssl = 'off'

-- Check: SSL requerido
SELECT type, address, auth_method
  FROM pg_hba_file_rules
  WHERE type = 'host';
-- WARN HIGH si: hay filas (reglas host sin SSL)
-- PASS si: tabla vacía (solo reglas hostssl)
-- SKIP si: pg_hba_file_rules no accesible (permisos)

-- Check: Versión TLS mínima
SHOW ssl_min_protocol_version;
-- PASS si: 'TLSv1.2' o 'TLSv1.3'
-- FAIL HIGH si: 'TLSv1', 'TLSv1.1', o vacío

-- Check: Certificado del servidor
SHOW ssl_cert_file;
-- Solo verifica que existe un certificado configurado
-- Análisis de expiración requiere leer el archivo (fuera del scope SQL)
```

### MySQL

```sql
-- Check: SSL habilitado
SHOW VARIABLES LIKE 'have_ssl';
-- PASS si: Value = 'YES'
-- FAIL CRITICAL si: Value = 'NO' o 'DISABLED'

-- Check: Transporte seguro requerido
SHOW VARIABLES LIKE 'require_secure_transport';
-- PASS si: Value = 'ON'
-- WARN HIGH si: Value = 'OFF'

-- Check: Versión TLS activa
SHOW STATUS LIKE 'Ssl_version';
-- PASS si: TLSv1.2 o TLSv1.3
-- WARN HIGH si: TLSv1.0, TLSv1.1, o vacío (sin conexión SSL activa)

-- Check: Cipher activo
SHOW STATUS LIKE 'Ssl_cipher';
-- INFO: reportar cipher sin fallo (referencia)
```

---

## 2. PrivilegeScanner — Privilegios y roles

**Clase:** `PrivilegeScanner`  
**Motores:** PostgreSQL, MySQL  
**Categoría:** `Category.AUTHZ`

### PostgreSQL

```sql
-- Check: Usuario conectado es SUPERUSER
SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls
  FROM pg_roles
  WHERE rolname = CURRENT_USER;
-- FAIL CRITICAL si: rolsuper = true
-- WARN HIGH si: rolcreaterole = true o rolcreatedb = true
-- PASS si: ninguno de los anteriores

-- Check: Roles con SUPERUSER activo
SELECT rolname
  FROM pg_roles
  WHERE rolsuper = true AND rolcanlogin = true;
-- WARN HIGH si: más de 1 rol con SUPERUSER (solo postgres debería tenerlo)

-- Check: Schema public con permisos abiertos
SELECT has_schema_privilege('PUBLIC', 'public', 'CREATE') AS public_can_create;
-- WARN MEDIUM si: true (PostgreSQL < 15 default inseguro)
-- PASS si: false

-- Check: Grants excesivos en tablas
SELECT grantee, table_schema, table_name, privilege_type
  FROM information_schema.role_table_grants
  WHERE grantee = 'PUBLIC'
    AND table_schema NOT IN ('pg_catalog', 'information_schema');
-- WARN MEDIUM si: hay filas (PUBLIC tiene acceso a tablas de usuario)

-- Check: Column-level grants (informativo)
SELECT grantee, table_schema, table_name, column_name, privilege_type
  FROM information_schema.column_privileges
  WHERE grantee NOT IN ('postgres', 'PUBLIC')
    AND table_schema NOT IN ('pg_catalog', 'information_schema')
  LIMIT 20;
-- INFO: listar para visibilidad
```

### MySQL

```sql
-- Check: Usuario conectado tiene ALL PRIVILEGES
SHOW GRANTS FOR CURRENT_USER();
-- FAIL CRITICAL si: output contiene 'ALL PRIVILEGES ON *.*'
-- WARN HIGH si: output contiene 'SUPER' o 'GRANT OPTION'

-- Check: Usuarios con privilegios globales excesivos
SELECT user, host, Super_priv, Grant_priv, File_priv, Shutdown_priv
  FROM mysql.user
  WHERE (Super_priv = 'Y' OR Grant_priv = 'Y' OR File_priv = 'Y')
    AND user != 'root';
-- WARN HIGH si: hay usuarios no-root con estos privilegios

-- Check: Wildcard grants
SELECT user, host, Db, Grant_priv
  FROM mysql.db
  WHERE Db = '%' AND Grant_priv = 'Y';
-- WARN MEDIUM si: hay usuarios con GRANT sobre cualquier DB
```

---

## 3. RLSScanner — Row Level Security *(PostgreSQL only)*

**Clase:** `RLSScanner`  
**Motores:** PostgreSQL únicamente  
**Categoría:** `Category.AUTHZ`

```sql
-- Check: Tablas con RLS habilitado vs. deshabilitado
SELECT
  schemaname,
  tablename,
  rowsecurity AS rls_enabled,
  forcerowsecurity AS rls_forced
FROM pg_tables
WHERE schemaname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
ORDER BY rls_enabled DESC;
-- WARN HIGH por cada tabla sin RLS en schemas de usuario
-- INFO: listar tablas con RLS activo

-- Check: Roles con BYPASSRLS
SELECT rolname, rolbypassrls
  FROM pg_roles
  WHERE rolbypassrls = true AND rolcanlogin = true;
-- FAIL CRITICAL si: hay roles con login que tienen BYPASSRLS
-- (excepto el superuser, que lo tiene implícito)

-- Check: Políticas RLS activas
SELECT
  schemaname,
  tablename,
  policyname,
  permissive,
  roles,
  cmd,
  qual,
  with_check
FROM pg_policies
ORDER BY schemaname, tablename;
-- INFO: listar todas las políticas para visibilidad

-- Check: Tablas con RLS sin políticas definidas
SELECT t.schemaname, t.tablename
  FROM pg_tables t
  LEFT JOIN pg_policies p
    ON t.schemaname = p.schemaname AND t.tablename = p.tablename
  WHERE t.rowsecurity = true
    AND p.policyname IS NULL
    AND t.schemaname NOT IN ('pg_catalog', 'information_schema');
-- WARN HIGH si: tabla tiene RLS=ON pero sin políticas (bloquea todo)
```

---

## 4. AuditScanner — Auditoría y logging

**Clase:** `AuditScanner`  
**Motores:** PostgreSQL, MySQL  
**Categoría:** `Category.AUDIT`

### PostgreSQL

```sql
-- Check: pgaudit instalado
SELECT name, installed_version, default_version
  FROM pg_available_extensions
  WHERE name = 'pgaudit';
-- WARN HIGH si: installed_version IS NULL (no instalado)
-- PASS si: installed_version IS NOT NULL

-- Check: pgaudit en shared_preload_libraries
SHOW shared_preload_libraries;
-- WARN HIGH si: output no contiene 'pgaudit'

-- Check: log_statement configurado
SHOW log_statement;
-- FAIL HIGH si: 'none'
-- WARN MEDIUM si: 'ddl' (solo DDL, no DML)
-- PASS si: 'mod' o 'all'

-- Check: log_connections y log_disconnections
SHOW log_connections;
SHOW log_disconnections;
-- WARN LOW si: 'off'
-- PASS si: 'on'

-- Check: log_failed_connections
SHOW log_connections;
-- INFO: verificar que fallas de auth se loguean

-- Check: log_duration para queries lentas
SHOW log_min_duration_statement;
-- INFO: reportar el valor configurado
```

### MySQL

```sql
-- Check: audit_log plugin activo
SELECT plugin_name, plugin_status
  FROM information_schema.plugins
  WHERE plugin_name LIKE '%audit%';
-- WARN HIGH si: sin filas (ningún plugin de audit instalado)

-- Check: general_log
SHOW VARIABLES LIKE 'general_log';
-- WARN MEDIUM si: Value = 'OFF'
-- PASS si: Value = 'ON'

-- Check: log_error configurado
SHOW VARIABLES LIKE 'log_error';
-- INFO: reportar destino del log de errores

-- Check: slow_query_log
SHOW VARIABLES LIKE 'slow_query_log';
SHOW VARIABLES LIKE 'long_query_time';
-- INFO: reportar configuración de slow queries
```

---

## 5. PasswordScanner — Política de contraseñas

**Clase:** `PasswordScanner`  
**Motores:** PostgreSQL, MySQL  
**Categoría:** `Category.AUTH`

### PostgreSQL

```sql
-- Check: Método de cifrado de contraseñas
SHOW password_encryption;
-- FAIL HIGH si: 'md5' (deprecated, rainbow table vulnerable)
-- PASS si: 'scram-sha-256'

-- Check: Usuarios con contraseñas expiradas
SELECT usename, valuntil
  FROM pg_user
  WHERE valuntil < NOW()
    AND valuntil IS NOT NULL;
-- WARN MEDIUM por cada usuario con contraseña expirada

-- Check: Usuarios sin política de expiración
SELECT usename, valuntil
  FROM pg_user
  WHERE valuntil IS NULL
    AND usename != 'postgres';
-- WARN LOW por cada usuario sin fecha de expiración

-- Check: Usuarios con contraseñas en texto plano (auth md5 en pg_hba)
SELECT type, address, auth_method
  FROM pg_hba_file_rules
  WHERE auth_method = 'md5';
-- WARN HIGH si: hay reglas con md5 (debería ser scram-sha-256)
-- FAIL CRITICAL si: auth_method = 'trust' (sin contraseña)
```

### MySQL

```sql
-- Check: validate_password plugin activo
SHOW VARIABLES LIKE 'validate_password%';
-- FAIL HIGH si: validate_password.check_user_name no existe (plugin no activo)
-- PASS si: el plugin está activo con configuración MEDIUM o STRONG

-- Check: Nivel de política de contraseñas
SHOW VARIABLES LIKE 'validate_password.policy';
-- WARN MEDIUM si: 'LOW'
-- PASS si: 'MEDIUM' o 'STRONG'

-- Check: Longitud mínima de contraseña
SHOW VARIABLES LIKE 'validate_password.length';
-- WARN LOW si: < 8
-- PASS si: >= 12 (recomendado)

-- Check: Plugin de autenticación por defecto
SHOW VARIABLES LIKE 'default_authentication_plugin';
-- FAIL HIGH si: 'mysql_native_password' (deprecated)
-- PASS si: 'caching_sha2_password' (recomendado MySQL 8+)

-- Check: Usuarios con contraseñas expiradas
SELECT user, host, password_expired
  FROM mysql.user
  WHERE password_expired = 'Y';
-- WARN MEDIUM por cada usuario con contraseña expirada

-- Check: Usuarios con contraseña vacía
SELECT user, host
  FROM mysql.user
  WHERE authentication_string = '';
-- FAIL CRITICAL si: hay usuarios sin contraseña
```

---

## 6. NetworkScanner — Restricciones de red

**Clase:** `NetworkScanner`  
**Motores:** PostgreSQL, MySQL  
**Categoría:** `Category.NETWORK`

### PostgreSQL

```sql
-- Check: Usuarios con restricción de host
SELECT usename, COALESCE(valuntil::text, 'no expiration') AS expiry
  FROM pg_user;
-- (La restricción de host está en pg_hba.conf, no en pg_user)

-- Check: Reglas pg_hba sin restricción de IP
SELECT type, database, user_name, address, auth_method
  FROM pg_hba_file_rules
  WHERE address IN ('0.0.0.0/0', '::/0', 'all')
    AND type IN ('host', 'hostssl');
-- WARN HIGH si: hay reglas con address='all' o CIDR abierto

-- Check: Conexiones activas y su origen
SELECT client_addr, count(*) as connections
  FROM pg_stat_activity
  WHERE client_addr IS NOT NULL
  GROUP BY client_addr
  ORDER BY connections DESC;
-- INFO: listar IPs actualmente conectadas

-- Check: Límite de conexiones por rol
SELECT rolname, rolconnlimit
  FROM pg_roles
  WHERE rolconnlimit = -1 AND rolcanlogin = true;
-- WARN LOW si: roles sin límite de conexiones (-1 = ilimitado)

-- Check: listen_addresses
SHOW listen_addresses;
-- WARN HIGH si: '*' (escucha en todas las interfaces)
-- PASS si: '127.0.0.1', 'localhost', o IP específica
```

### MySQL

```sql
-- Check: Usuarios con host comodín
SELECT user, host
  FROM mysql.user
  WHERE host = '%';
-- FAIL HIGH si: hay usuarios con host='%' (acceso desde cualquier IP)
-- (excepto si el usuario tiene contraseña muy fuerte y SSL requerido)

-- Check: bind-address configurado
SHOW VARIABLES LIKE 'bind_address';
-- WARN HIGH si: '0.0.0.0' o '::' (escucha en todas las interfaces)
-- PASS si: '127.0.0.1' o IP específica

-- Check: Puerto de escucha
SHOW VARIABLES LIKE 'port';
-- INFO: reportar el puerto activo

-- Check: max_connections
SHOW VARIABLES LIKE 'max_connections';
-- INFO: reportar para referencia

-- Check: Usuarios sin contraseña accesibles externamente
SELECT user, host
  FROM mysql.user
  WHERE host != 'localhost'
    AND host != '127.0.0.1'
    AND authentication_string = '';
-- FAIL CRITICAL si: usuarios externos sin contraseña
```

---

## Permisos Mínimos Recomendados por Motor

### PostgreSQL — Usuario de auditoría

```sql
-- Crear usuario de auditoría con permisos mínimos
CREATE USER dbsec_auditor WITH PASSWORD 'secure_password';

-- Permisos de monitoring (pg_monitor incluye pg_read_all_stats, pg_stat_scan_tables)
GRANT pg_monitor TO dbsec_auditor;

-- Acceso a vistas del catálogo necesarias para los scanners
GRANT SELECT ON pg_hba_file_rules TO dbsec_auditor;
GRANT SELECT ON pg_policies TO dbsec_auditor;
GRANT SELECT ON information_schema.role_table_grants TO dbsec_auditor;
GRANT SELECT ON information_schema.column_privileges TO dbsec_auditor;
```

### MySQL — Usuario de auditoría

```sql
-- Crear usuario de auditoría con permisos mínimos
CREATE USER 'dbsec_auditor'@'%' IDENTIFIED BY 'secure_password';

-- Permisos de solo lectura sobre tablas del sistema
GRANT SELECT ON mysql.user TO 'dbsec_auditor'@'%';
GRANT SELECT ON mysql.db TO 'dbsec_auditor'@'%';
GRANT SELECT ON information_schema.* TO 'dbsec_auditor'@'%';
GRANT PROCESS ON *.* TO 'dbsec_auditor'@'%';    -- Para SHOW STATUS
GRANT REPLICATION CLIENT ON *.* TO 'dbsec_auditor'@'%';   -- Para SHOW VARIABLES

FLUSH PRIVILEGES;
```
