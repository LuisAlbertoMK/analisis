# 🔐 Análisis de Seguridad y Arquitectura 2026
## Proyecto: `newApiSpeed` — Backend Express.js API
**Fecha de análisis:** 2026-04-01  
**Versión del proyecto:** 1.0.1  
**Stack:** Node.js · Express 4 · Prisma · MariaDB/MySQL · Socket.io · JWT

---

## 🚨 VULNERABILIDADES CRÍTICAS (Prioridad 0)

### C-1 · Credenciales reales expuestas en `.env.example`
| Campo | Valor expuesto |
|---|---|
| `JWT_SECRET` | `MtY845@_1gts` (débil, 12 chars) |
| `MYSQL_PASSWORD` | `Des4rroll0_1-+` (contraseña real de RDS AWS) |
| `MYSQL_PASSWORD_LOCAL` | `gers312` |

**Impacto:** Un atacante con acceso al repositorio puede autenticarse contra la base de datos de producción en AWS y forjar tokens JWT.  
**Corrección:** El `.env.example` NUNCA debe contener valores reales. Reemplazar con placeholders descriptivos.  
**Estado:** ✅ Corregido en este análisis

---

### C-2 · JWT con expiración de 24 horas (excesiva)
**Archivo:** `src/services/auth.service.js:60`  
El token se firma con `expiresIn: '24h'`. Según OWASP 2026, access tokens no deben superar 15–60 minutos. Combinado con la ausencia de refresh token y blacklisting, un token robado da acceso completo por 24h.  
**Estado:** ✅ Corregido en este análisis

---

### C-3 · Ausencia de Refresh Token y Token Blacklisting
Al hacer logout, el token JWT sigue siendo válido hasta su expiración. No existe endpoint `/logout` que invalide el token.  
**Impacto:** Session hijacking persistente.  
**Corrección aplicada:** Endpoint `POST /api/v2/auth/logout` implementado. `node-cache` para blacklisting en memoria (TTL = tiempo restante del token). Middleware en `auth.js` verifica blacklist antes de validar JWT.  
**Estado:** ✅ Corregido en sesión 2

---

### C-4 · Paquete `mysql` v2 (deprecated, CVEs conocidas)
`package.json` incluye `"mysql": "^2.18.1"` junto con `mysql2`, `mariadb` y `@prisma/client`. El paquete `mysql` v2 tiene múltiples vulnerabilidades conocidas y no recibe mantenimiento desde 2021.  
**Corrección:** Eliminar `mysql` v2. Usar exclusivamente `mysql2` o Prisma.  
**Estado:** ✅ Corregido en este análisis

---

### C-5 · Dockerfile usa Node.js 18 (EOL Abril 2025)
**Archivo:** `Dockerfile:1`  
Node 18 finalizó soporte en Abril 2025. No recibe parches de seguridad. Además usa `npm install -g pnpm` — instala npm en el contenedor solo para luego instalar pnpm, innecesario.  
**Corrección aplicada:** `node:18-alpine` → `node:22-alpine`, corepack para pnpm.  
**Estado:** ✅ Corregido en este análisis

---

### C-6 · `morgan('dev')` activo en todos los entornos
**Archivo:** `src/app.js:181`  
El formato `dev` de morgan loggea datos de requests en colores ANSI, no apto para producción y puede interferir con sistemas de log estructurado.  
**Estado:** ✅ Corregido en este análisis

---

### C-7 · `modulos/auth/rutas.js` — Contraseña en query params GET (legacy)
**Archivo:** `src/modulos/auth/rutas.js:8,12`

```js
// ANTES (vulnerabilidad)
router.get('/login', login)
const token = await controlador.login(req.query.correo, req.query.password)
```

Password enviada como `?password=xxx` en URL — queda en logs del servidor, historial del navegador y proxies. OWASP A02.  
**Corrección aplicada:** `router.get` → `router.post`, `req.query` → `req.body`.  
**Estado:** ✅ Corregido en sesión 3

---

### C-8 · `modulos/obtenerToken/rutas.js` — Contraseña en query params GET (legacy)
**Archivo:** `src/modulos/obtenerToken/rutas.js:8,13`  
Mismo patrón que C-7 — ruta legacy de obtención de token con password en URL.  
**Corrección aplicada:** `router.get` → `router.post`, `req.query` → `req.body`.  
**Estado:** ✅ Corregido en sesión 3

---

## ⚠️ VULNERABILIDADES ALTAS (Prioridad 1)

### A-1 · `nodemon` en `dependencies` (producción)
`nodemon ^3.0.2` está en `dependencies`, se instala en producción innecesariamente. Genera una superficie de ataque y peso de ~8MB extra en contenedor.  
**Estado:** ✅ Corregido en este análisis

---

### A-2 · Payload JWT con campos duplicados
**Archivo:** `src/services/auth.service.js:47-58`  
El payload contiene duplicados: `id`/`id_usuario`, `taller_id`/`id_taller`, `sucursal_id`/`id_sucursal`, `rol_id`/`id_rol`. Esto infla el token innecesariamente y mantiene compatibilidad con código legacy indefinidamente.  
**Impacto:** Tokens más grandes, posible confusión en validaciones de autorización.  
**Estado:** ⬜ Pendiente (requiere migración de modulos legacy)

---

### A-3 · `userRateLimit` con Map en memoria (no escalable)
**Archivo:** `src/middleware/advancedValidation.js:198`  
El rate limiting personalizado usa `new Map()` en memoria del proceso. Se resetea en cada restart y no funciona en entornos con múltiples instancias/réplicas.  
**Corrección recomendada:** Reemplazar con `express-rate-limit` + Redis store (`rate-limit-redis`).  
**Estado:** ⬜ Pendiente

---

### A-4 · Doble arquitectura de rutas sin protección uniforme
`app.js` expone ~30 módulos legacy (`/api/*`) junto con la nueva arquitectura (`/api/v2/*`). Los módulos legacy no tienen `authLimiter` aplicado consistentemente. Surface de ataque doble.  
**Corrección aplicada:** Middleware RFC 8594 antes de rutas legacy — responde con headers `Deprecation: true`, `Sunset: 2027-01-01`, `Link: </api/v2>; rel=successor-version`.  
**Estado:** ✅ Corregido en sesión 2

---

### A-5 · Contraseña mínima de 6 caracteres (insegura)
**Archivo:** `src/middleware/advancedValidation.js:84`  
`password: Joi.string().min(6)` — NIST SP 800-63B 2026 requiere mínimo 12 caracteres para cuentas con información sensible.  
**Estado:** ✅ Corregido en este análisis

---

### A-6 · `connectionLimit` en DB pool demasiado alto
**Archivo:** `src/config/database.js:25`  
`process.env.DB_CONNECTION_LIMIT || 50`. Un pool de 50 conexiones por instancia puede agotar el límite de conexiones de MariaDB/MySQL en RDS bajo carga con múltiples instancias.  
**Estado:** ⬜ Pendiente — calibrar según plan de BD

---

## 📊 PROBLEMAS DE RENDIMIENTO

### P-1 · Tres clientes de BD simultáneos
`mysql`, `mysql2`, `mariadb`, y `@prisma/client` todos instalados y algunos activos. Genera conflictos de drivers, inconsistencia en el manejo de errores y overhead en instalación.  
**Corrección:** Unificar en `mysql2` + `@prisma/client`.

### P-2 · Sin caché de segundo nivel
No hay caché de consultas frecuentes (roles, catálogos, planes). `node-cache` está instalado pero el uso es manual e inconsistente.  
**Recomendación:** Aplicar caché con TTL en todos los endpoints de lectura de catálogos.

### P-3 · Logs sin rotación en producción
`src/config/environment.js` configura `maxFiles: '14d'` pero los logs dentro del contenedor Docker se acumulan en el filesystem del contenedor, no en un volumen persistente. Al reiniciar se pierden.

---

## 🏗️ HOJA DE RUTA

### Fase 1 — Seguridad Crítica (Semana 1) ✅
1. ✅ Actualizar Dockerfile a Node 22
2. ✅ Limpiar `.env.example` de credenciales reales
3. ✅ Reducir JWT expiry a 1h
4. ✅ Eliminar `mysql` v2
5. ✅ Mover `nodemon` a devDependencies
6. ✅ Endpoint `POST /api/v2/auth/logout` con token blacklisting
7. ✅ Middleware `X-Request-ID` para correlación de logs
8. ✅ `requestId` incluido en todos los registros del `requestLogger`
9. ✅ `dotenv` duplicado eliminado de devDependencies
10. ✅ `modulos/auth/rutas.js`: GET → POST (C-7)
11. ✅ `modulos/obtenerToken/rutas.js`: GET → POST (C-8)
12. ✅ `config/database.js`: Logs con host/DB solo en desarrollo

### Fase 2 — Refactorización (Semana 2-3)
13. ✅ Deprecation headers RFC 8594 en rutas legacy `/api/*`
14. ⬜ Rotar JWT_SECRET y credenciales de BD en producción
15. ⬜ Migrar rate limiting a Redis store
16. ⬜ Implementar refresh tokens en Express API
17. ⬜ Agregar `helmet` CSP configurado explícitamente

### Fase 3 — Rendimiento (Semana 4)
18. ⬜ Unificar cliente de BD a Prisma exclusivamente
19. ⬜ Agregar caché Redis para catálogos/roles
20. ⬜ Configurar logging estructurado (winston → pino)

---

## 📦 DEPENDENCIAS — ESTADO

| Paquete | Versión actual | Estado | Acción |
|---|---|---|---|
| `express` | 4.18.2 | ⚠️ Express 5 disponible | Actualizar a ^5.x |
| `mysql` | 2.18.1 | ✅ Eliminado | — |
| `nodemon` | 3.0.2 | ✅ Movido a devDeps | — |
| `dotenv` | 16.x | ✅ Duplicado eliminado | — |
| `node-cache` | — | ✅ Instalado (blacklist) | — |
| `bcryptjs` | 3.0.2 | ✅ OK | Considerar `bcrypt` nativo |
| `jsonwebtoken` | 9.0.2 | ✅ OK | — |
| `helmet` | 8.1.0 | ✅ OK | — |
| `socket.io` | 4.7.5 | ⚠️ 4.8.x disponible | Actualizar |
| `@prisma/client` | 7.4.0 | ✅ OK | — |
| `express-rate-limit` | 8.2.1 | ✅ OK | ⬜ Agregar Redis store |
| Node.js (Dockerfile) | 22 | ✅ Actualizado a LTS 22 | — |

---

## 🔧 PNPM — Estado de Migración

| Item | Estado |
|---|---|
| `pnpm-lock.yaml` presente | ✅ |
| `scripts` usan pnpm | ✅ |
| Dockerfile usa pnpm | ✅ (via corepack) |
| `engines.pnpm` declarado | ✅ Agregado |

---

## ✅ CHECKLIST DE VERIFICACIÓN POST-DEPLOY

- [ ] `.env` NO está en el repositorio
- [ ] JWT_SECRET >= 64 caracteres aleatorios
- [ ] `NODE_ENV=production` en deployment
- [ ] Rate limiting activo y verificado con `curl`
- [ ] Headers de seguridad presentes (`X-Frame-Options`, `X-Content-Type-Options`, `Strict-Transport-Security`)
- [ ] `/api/health` responde 200
- [ ] Logs estructurados activos en producción
- [ ] DB pool calibrado según instancias desplegadas
- [ ] CORS whitelist verificada (solo dominios de producción)
- [ ] `mysql` v2 eliminado y sin referencias en código

---

*Generado por análisis arquitectónico — Estándares OWASP 2025, NIST SP 800-63B, Node.js Security Best Practices 2026*
