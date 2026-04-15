# 🔐 Análisis de Seguridad y Arquitectura 2026
## Proyecto: `erp-talleres` — ERP Multi-Taller SaaS (Monorepo)
**Fecha de análisis:** 2026-04-01  
**Versión del proyecto:** 4.0.0  
**Stack:** NestJS 11 · Angular 21 · PostgreSQL 16 · Redis 7 · Prisma 5 · PgBouncer · Docker Compose · TypeScript 5.9

---

## 🚨 VULNERABILIDADES CRÍTICAS (Prioridad 0)

### C-1 · `PGBOUNCER_AUTH_TYPE: plain` — Contraseñas en texto claro
**Archivo:** `docker-compose.yml:46`  
PgBouncer está configurado con autenticación `plain`, lo que transmite las credenciales de conexión a PostgreSQL en texto plano entre los contenedores. Aunque la red interna de Docker es relativamente segura, cualquier intercepción de red (MITM entre contenedores comprometidos, `docker network inspect`) expone las credenciales.  
**Corrección aplicada:** Cambiar a `scram-sha-256`.  
**Estado:** ✅ Corregido en este análisis

---

### C-2 · Contraseñas fallback conocidas públicamente en `docker-compose.yml`
**Archivo:** `docker-compose.yml:12, 40, 63, 84`  
```yaml
POSTGRES_PASSWORD: ${DB_PASSWORD:-erp_secret_2026}
REDIS_PASSWORD: ${REDIS_PASSWORD:-redis_secret_2026}
MINIO_ROOT_PASSWORD: ${MINIO_ROOT_PASSWORD:-minio_secret_2026}
```
Si el archivo `.env` no existe o no define estas variables, Docker Compose usa los valores fallback. Estos valores son públicamente visibles en el repositorio y conocidos por cualquiera que vea el código.  
**Corrección aplicada:** Eliminar valores fallback — el sistema debe fallar ruidosamente si no se configuran.  
**Estado:** ✅ Corregido en este análisis

---

### C-3 · `log_statement=all` en PostgreSQL — Datos sensibles en logs
**Archivo:** `docker-compose.yml:13`  
```yaml
-c log_statement=all
```
Esta directiva loggea **todas** las sentencias SQL ejecutadas, incluyendo passwords en queries de INSERT/UPDATE de usuarios, tokens, datos personales. En producción esto viola GDPR/LFPDPPP.  
**Corrección aplicada:** Eliminar `log_statement=all` de producción.  
**Estado:** ✅ Corregido en este análisis

---

### C-4 · Token Blacklisting no implementado (Redis comentado)
**Archivo:** `src/common/guards/jwt-auth.guard.ts:10`  
```typescript
// import { InjectRedis } from '@nestjs-modules/ioredis'; // Comentado - Redis opcional
import Redis from 'ioredis'; // Importado pero nunca inyectado ni usado
```
El guard importa `Redis` pero no lo usa. No hay verificación de tokens revocados. Un token robado o de un usuario eliminado/suspendido permanece válido hasta su expiración.  
**Impacto:** Session hijacking persistente hasta expiración del token (15m según `.env.example`).  
**Estado:** ✅ Corregido en sesión 2 (implementado con Redis)

---

### C-5 · `ConfigModule` sin validación de variables de entorno requeridas
**Archivo:** `src/app.module.ts:60`  
```typescript
ConfigModule.forRoot({ isGlobal: true })
```
Sin `validationSchema`, el servidor arranca aunque falten variables críticas como `JWT_SECRET`, `DATABASE_URL` o `BCRYPT_PEPPER`. El fallo ocurre en runtime al intentar usarlas.  
**Corrección aplicada:** Agregar validación con `Joi`.  
**Estado:** ✅ Corregido en este análisis

---

### C-6 · Redis sin autenticación TLS en `docker-compose.yml`
**Archivo:** `docker-compose.yml:71`  
El healthcheck incluye la contraseña en texto plano en la línea de comando:
```yaml
test: ["CMD", "redis-cli", "-a", "${REDIS_PASSWORD:-redis_secret_2026}", "ping"]
```
La contraseña aparece en la salida de `docker inspect`, `docker ps`, y logs del sistema.  
**Corrección aplicada:** Usar `REDISCLI_AUTH` env var en el healthcheck.  
**Estado:** ✅ Corregido en este análisis

---

### C-7 · `usuarios.controller.ts` — Contraseña por defecto hardcodeada
**Archivo:** `src/modules/usuarios/usuarios.controller.ts:58`

```typescript
// ANTES (vulnerabilidad)
const passwordHash = await bcrypt.hash((dto.password || 'TempPass123!') + pepper, rounds);
```

Si `dto.password` no se envía en el request, el usuario se crea con la contraseña predecible `TempPass123!` — conocida por cualquiera que lea el código.  
**Corrección aplicada:** Lanzar `BadRequestException('La contraseña es requerida')` cuando `dto.password` es falsy.  
**Estado:** ✅ Corregido en sesión 3

---

### C-8 · `jwt.strategy.ts` — Fallback de secret JWT hardcodeado
**Archivo:** `src/auth/strategies/jwt.strategy.ts:14`

```typescript
// ANTES (vulnerable)
secretOrKey: config.get<string>('JWT_SECRET') || 'fallback-secret',
```

Si `JWT_SECRET` no está en el entorno, Passport acepta y firma tokens con `'fallback-secret'` — una cadena pública conocida que invalida toda la seguridad JWT. Cualquier atacante puede generar tokens válidos firmando con este valor.  
**Corrección aplicada:**
```typescript
// DESPUÉS (corregido)
secretOrKey: config.get<string>('JWT_SECRET'),
```

**Adendum:** El mismo patrón existía en `jwt-refresh.strategy.ts:16` — también corregido.  
**Estado:** ✅ Corregido en sesión 4

---

### C-9 · `env.validation.ts` — `BCRYPT_PEPPER` opcional con valor conocido por defecto
**Archivo:** `src/config/env.validation.ts:46-48`

```typescript
// ANTES (vulnerable)
@IsString()
@IsOptional()
BCRYPT_PEPPER = 'default-pepper-change-in-production';
```

El decorator `@IsOptional()` junto al valor por defecto permitía que el servidor arrancara sin `BCRYPT_PEPPER` configurado, usando una cadena pública conocida como pepper. Esto anula el beneficio del pepper en bcrypt.  
**Corrección aplicada:**
```typescript
// DESPUÉS (corregido)
@IsString()
BCRYPT_PEPPER: string;
```

**⚠️ Acción pendiente:** Generar un pepper aleatorio de 32+ chars y asignarlo en el `.env` de producción.  
**Estado:** ✅ Corregido en sesión 4

---

## ⚠️ VULNERABILIDADES ALTAS (Prioridad 1)

### A-1 · Swagger expuesto en staging
**Archivo:** `src/main.ts:73`  
```typescript
const isDev = process.env.NODE_ENV !== 'production';
if (isDev) { // expone Swagger en staging, test, etc.
```
Swagger documenta toda la API con ejemplos de payloads. Un atacante con acceso a staging puede mapear todos los endpoints, modelos de datos y probar ataques.  
**Corrección aplicada:** `isDev` → `process.env.NODE_ENV === 'development'`.  
**Estado:** ✅ Corregido en este análisis

---

### A-2 · 2FA con `speakeasy` instalado pero sin endpoint expuesto
**Paquete:** `speakeasy ^2.0.0` en `dependencies`  
`AuthService` no expone `enable2FA`, `verify2FA`, ni `generateQR`. El paquete está instalado en producción sin ser usado. Surface de ataque sin beneficio.  
**Corrección recomendada:** Implementar o eliminar el paquete hasta que se complete la feature.  
**Estado:** ⬜ Pendiente

---

### A-3 · `@anthropic-ai/sdk` en dependencies de producción
El SDK de Anthropic (Claude AI) está en `dependencies` de producción. Si la feature de IA está en desarrollo o es opcional, este paquete no debe ir a producción pues:
- Aumenta el tamaño del bundle/imagen Docker
- Expone una dependencia externa con posibles CVEs de seguridad en la cadena de suministro  
**Estado:** ⬜ Evaluar mover a devDependencies o feature-flag

---

### A-4 · `BullModule` sin retry y dead-letter queue configurados
**Archivo:** `src/app.module.ts:68`  
Bull sin configuración de reintentos puede perder jobs silenciosamente en caso de fallo de Redis. En un ERP, jobs perdidos de notificaciones o pagos tienen impacto de negocio directo.  
**Estado:** ✅ Corregido en sesión 2 (retry exponencial agregado)

---

### A-5 · `ThrottlerModule` sin storage Redis (en memoria)
**Archivo:** `src/app.module.ts:63`  
```typescript
ThrottlerModule.forRootAsync({
  useFactory: () => ({ throttlers: [{ ttl: 60000, limit: 100 }] })
})
```
Sin `storage` configurado, los contadores de throttling se guardan en memoria del proceso. No funciona en entornos multi-instancia y se resetea en cada restart.  
**Corrección recomendada:** Agregar `ThrottlerStorageRedisService`.  
**Estado:** ✅ Corregido en sesión 3 (`RedisThrottlerStorage` implementado)

---

### A-6 · `conekta-webhook.controller.ts` — Firmas de webhook de pago no verificadas
**Archivo:** `src/modules/pagos/conekta-webhook.controller.ts:18-31`

```typescript
// ACTUAL (vulnerable)
@Headers('conekta-signature') signature: string,
// ... firma recibida pero NUNCA verificada
// TODO: verificar firma HMAC con CONEKTA_WEBHOOK_SECRET
if (body?.type === 'order.paid') {
  // procesar pago directamente sin verificar autenticidad
}
```

Ambos handlers (`/pagos/webhook/conekta` y `/pagos/webhook/stripe`) reciben la firma HTTP del proveedor pero **nunca la verifican**. Cualquier atacante puede forjar un `POST` simulando `{ "type": "order.paid" }` y desencadenar la confirmación de un pago que nunca ocurrió.  
**Impacto:** OWASP A01 (Broken Access Control) — fraude financiero, confirmación de pagos falsos.  
**Corrección recomendada:**
```typescript
// Conekta
const webhookSecret = this.config.get('CONEKTA_WEBHOOK_SECRET');
const expectedSig = crypto.createHmac('sha256', webhookSecret)
  .update(req.rawBody).digest('hex');
if (signature !== expectedSig) throw new UnauthorizedException('Firma inválida');

// Stripe
const event = stripe.webhooks.constructEvent(
  req.rawBody, signature, this.config.get('STRIPE_WEBHOOK_SECRET')
);
```

**⚠️ Acción pendiente:** Mientras no se implemente la verificación, el endpoint es un vector de fraude abierto.  
**Estado:** ⬜ Pendiente

---

## 📊 PROBLEMAS DE RENDIMIENTO

### P-1 · `log_statement=all` en PostgreSQL genera overhead masivo
Loggear todas las queries puede reducir el throughput de PostgreSQL hasta un 30% bajo carga alta. Eliminar en producción (ver C-3 corregido).

### P-2 · PgBouncer en modo `transaction` — incompatible con Prisma interactive transactions
**Archivo:** `docker-compose.yml:41`  
`PGBOUNCER_POOL_MODE: transaction` es incompatible con `$transaction()` de Prisma que usa `interactive transactions`. Prisma requiere `session` mode o `DATABASE_DIRECT_URL` apuntando directamente a PostgreSQL para transacciones.  
**Estado:** ⬜ Documentar explícitamente en README

### P-3 · Imagen de Docker sin multi-stage build para producción
El `docker-compose.yml` para producción usaría la misma imagen que incluye `devDependencies`, `node_modules` de build, etc.

---

## 🏗️ HOJA DE RUTA

### Fase 1 — Seguridad Crítica (Semana 1) ✅
1. ✅ PGBOUNCER_AUTH_TYPE plain → scram-sha-256
2. ✅ Eliminar contraseñas fallback del docker-compose
3. ✅ Eliminar log_statement=all de Postgres
4. ✅ Swagger solo en development (no staging)
5. ✅ ConfigModule con validationSchema
6. ✅ Healthcheck Redis sin contraseña en línea de comando

### Fase 2 — Hardening (Semana 2–3) ✅
7. ✅ Token blacklisting con Redis en JwtAuthGuard (`blacklist:{token}`)
8. ✅ ThrottlerModule con `RedisThrottlerStorage` (multi-instancia)
9. ✅ BullModule con `defaultJobOptions` (retry exponencial + removeOnComplete)
10. ✅ Todos los guards registrados en `providers` (fix DI global)
11. ✅ `redis.module.ts`: `console.error` → NestJS `Logger` estructurado
12. ✅ `usuarios.controller.ts`: `TempPass123!` → `BadRequestException`
13. ⬜ Completar implementación 2FA o remover `speakeasy`
14. ⬜ Multi-stage Dockerfile para producción

### Fase 3 — Observabilidad (Semana 3-4)
15. ⬜ Activar nestjs-pino logger (actualmente comentado en main.ts)
16. ⬜ Configurar OpenTelemetry (OTEL_EXPORTER_OTLP_ENDPOINT ya definido)
17. ⬜ Sentry DSN configurado
18. ⬜ Agregar índices de auditoría en tabla audit_log

---

## 📦 DEPENDENCIAS — ESTADO

| Paquete | Versión | Estado | Acción |
|---|---|---|---|
| `@nestjs/common` | 11.1.0 | ✅ Última | — |
| `@prisma/client` | 5.22.0 | ✅ OK | — |
| `@nestjs/jwt` | 10.2.0 | ✅ OK | — |
| `speakeasy` | 2.0.0 | ⚠️ Sin uso activo | Implementar o remover |
| `@anthropic-ai/sdk` | 0.35.0 | ⚠️ En prod | Evaluar |
| `bcrypt` | 6.0.0 | ✅ OK | — |
| `helmet` | 7.1.0 | ✅ OK | — |
| `ioredis` | 5.4.1 | ✅ OK | Integrar en guard |
| `stripe` | 17.0.0 | ✅ OK | — |
| Docker: `pgbouncer/pgbouncer` | latest | ⚠️ Tag flotante | Pin a versión específica |
| Docker: `minio/minio` | latest | ⚠️ Tag flotante | Pin a versión específica |
| Docker: `mailhog/mailhog` | latest | ⚠️ Tag flotante | Pin a versión específica |

---

## 🔧 PNPM — Estado de Migración

| Item | Estado |
|---|---|
| `pnpm-workspace.yaml` presente | ✅ |
| `pnpm-lock.yaml` presente | ✅ |
| `scripts` del root usan pnpm | ✅ |
| `engines.pnpm >= 9` declarado | ✅ |
| Docker Compose usa `pnpm dev` / `pnpm start` | ✅ |
| `docker-compose.yml` usa `command: pnpm dev` | ✅ |

> **El proyecto erp-talleres ya usa pnpm correctamente en todos los niveles.**

---

## ✅ CHECKLIST DE VERIFICACIÓN POST-DEPLOY

- [ ] `.env` con todos los secrets reales (nunca fallbacks de docker-compose)
- [ ] `PGBOUNCER_AUTH_TYPE=scram-sha-256` en producción
- [ ] PostgreSQL sin `log_statement=all`
- [ ] Swagger deshabilitado en producción (`NODE_ENV=production`)
- [ ] Redis con contraseña fuerte (no fallback)
- [x] Token blacklisting implementado — `jwt-auth.guard.ts` + `blacklist:{token}` en Redis
- [x] ThrottlerModule con Redis storage en multi-instancia (`RedisThrottlerStorage`)
- [ ] MinIO con credenciales de producción (no minioadmin)
- [ ] Imágenes Docker sin tag `latest` (fijar versiones)
- [ ] `DATABASE_DIRECT_URL` apunta a PostgreSQL directo para migraciones
- [ ] `DATABASE_URL` apunta a PgBouncer para runtime
- [ ] Sentry DSN configurado y enviando errores
- [ ] `pnpm audit` sin vulnerabilidades críticas
- [ ] `pnpm install` ejecutado para instalar `joi` y sincronizar lockfile

---

*Generado por análisis arquitectónico — Estándares OWASP 2025, CWE Top 25, NestJS Security Checklist 2026*
