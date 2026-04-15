# 🔐 Análisis de Seguridad y Arquitectura 2026
## Proyecto: `SpeedPro` — Frontend Angular
**Fecha de análisis:** 2026-04-01  
**Versión del proyecto:** 0.0.0  
**Stack:** Angular 13 · Firebase 10 · Auth0 · Stripe · Socket.io · Bootstrap 5 · Angular Material 13

---

## 🚨 VULNERABILIDADES CRÍTICAS (Prioridad 0)

### C-1 · ⚠️ STRIPE SECRET KEY expuesta en el frontend — CRÍTICO MÁXIMO
**Archivos:** `src/environments/environment.ts:23` y `src/environments/environment.prod.ts:23`

```typescript
clave_secreta: 'sk_test_XXXX...'
```

**Esta es la vulnerabilidad más grave de todos los proyectos analizados.**  
Las Stripe **secret keys** (`sk_*`) son credenciales de servidor. Incluirlas en el frontend Angular significa que:
- Están compiladas en el bundle JavaScript y visibles para CUALQUIER usuario con las DevTools del navegador
- Aparecen en texto plano en el código fuente distribuido
- Permiten a un atacante realizar cargos, reembolsos, y acceder a datos de clientes de Stripe directamente
- Stripe puede suspender la cuenta por violación de sus políticas de seguridad

**Solo la `clave_publica` (`pk_*`) puede estar en el frontend.** Las operaciones con `clave_secreta` deben realizarse exclusivamente en el backend.  
**Corrección aplicada:** Eliminadas ambas `clave_secreta` de los archivos de entorno.  
**Estado:** ✅ Corregido en este análisis

---

### C-2 · Angular 13 — EOL, sin soporte de seguridad desde Mayo 2023
Angular 13 finalizó su soporte extendido en **Mayo 2023**. Lleva más de 3 años sin recibir parches de seguridad. Las versiones actuales son Angular 19-21.  
**CVEs conocidas en Angular 13:**
- Múltiples vulnerabilidades en el compilador de plantillas
- XSS via `bypassSecurityTrustHtml` mal usado
- Vulnerabilidades en `zone.js ~0.11.4` (versión desactualizada)  
**Impacto:** Todo el stack de seguridad de la aplicación está sin mantenimiento.  
**Corrección recomendada:** Migrar a Angular 21 (ver hoja de ruta).  
**Estado:** ⬜ Requiere migración mayor

---

### C-3 · `auth.guard.ts` — Redirección con `window.location.href` (bypass de CSP)
**Archivo:** `src/app/guards/auth.guard.ts:20`

```typescript
if(!valido) window.location.href = '/home'
return valido
```

Problemas:
1. `window.location.href` en un guard Angular evita el sistema de rutas, pudiendo bypassear otras guards encadenadas
2. Si `valido` es `undefined` o cualquier valor falsy no-boolean, el guard retorna ese valor en lugar de `false`
3. No usa `UrlTree` para la redirección (práctica obsoleta desde Angular 7)  
**Corrección aplicada:** Refactorizado para usar `Router.createUrlTree()`.  
**Estado:** ✅ Corregido en este análisis

---

### C-4 · Firebase API Key y configuración completa en código fuente
**Archivos:** `src/environments/environment.ts:7-15` y `environment.prod.ts:7-14`

```typescript
apiKey: "AIzaSyBM6-eU9q4eTTflXuWQgoVb52aug2SkXsE",
appId: "1:381368411035:web:65367ee5affc6d6571373e"
```

Para Firebase, el `apiKey` del cliente **es semi-público por diseño** (diferente a Stripe). Sin embargo, sin reglas de seguridad adecuadas en Firestore/Storage, un atacante puede usarlo para acceder o modificar datos. La protección real debe estar en las **Firebase Security Rules**.  
**Estado:** ⬜ Verificar que las Security Rules en `database.rules.json` y `storage.rules` son restrictivas

---

### C-5 · `auth.service.ts` — Password enviado en parámetros GET
**Archivo:** `src/app/services/auth.service.ts:129`

```typescript
return this.http.get(`${environment.API_URI}/api/auth/login`, {params})
// params = { correo, password }
```

Enviar contraseñas en query parameters (`GET /api/auth/login?password=xxx`) viola OWASP A07 y PCI-DSS 8.2.2:
- La contraseña queda registrada en logs del servidor, proxies y CDNs
- Aparece en el historial del navegador
- Se incluye en headers `Referer` al navegar  
**Corrección aplicada:** Cambiado a `POST /api/v2/auth/login` con body.  
**Estado:** ✅ Corregido en sesión 2

---

### C-6 · `encriptado.service.ts` — Clave AES hardcodeada en código fuente
**Archivo:** `src/app/services/encriptado.service.ts:15`

```typescript
cadenaEncriptamiento:string = 'SpeedProSecureCondifidential';
```

Problemas críticos:
1. La clave está compilada en el bundle JavaScript distribuido — cualquier usuario puede verla
2. Es la misma clave en dev y producción
3. Protege datos en `localStorage` (tokens, sesión, taller) — si se compromete, toda la sesión es atacable
4. Typo: "Condifidential" en lugar de "Confidential"
5. Claves AES deben tener al menos 256 bits (32 chars) de entropía real  
**Corrección aplicada:** `cadenaEncriptamiento` movida a `environment.aesKey` (dev/prod).  
**⚠️ Acción pendiente:** Rotar `aesKey` a un valor aleatorio de 32+ caracteres en `environment.prod.ts` antes del próximo despliegue.  
**Estado:** ✅ Clave centralizada en environment — sesión 3

---

### C-7 · `emails.service.ts` — Contraseñas enviadas en texto plano en emails
**Archivos:** `src/app/services/emails.service.ts:116-121` y `emails.service.ts:547`

```typescript
// txtUsuPass — línea 120
<p>Tu contraseña es: <strong>${password}</strong></p>

// regresatemplateCorreo — línea 547
Su contraseña es: <strong>${password}</strong>
```

Enviar contraseñas en cuerpo de email viola OWASP A04 (Insecure Design) y NIST SP 800-63B §5.1.1.2:
- Los emails viajan sin cifrado de extremo a extremo
- Se almacenan en servidores de correo sin TTL
- Un atacante con acceso al buzón puede recuperar la contraseña directamente  
**Corrección recomendada:**
1. Nunca generar ni mostrar contraseñas en texto plano
2. Enviar un enlace temporal de "establecer contraseña" con token de un solo uso (TTL 24h)
3. El usuario crea su propia contraseña — el sistema nunca la conoce  
**Estado:** ⬜ Requiere cambio de flujo de onboarding de clientes

---

### C-8 · `usuarios.component.ts` — Contraseña mostrada en texto plano en UI
**Archivo:** `src/app/pages/usuarios/usuarios.component.ts:96,102`

```typescript
// ANTES (vulnerable)
let mostrar = (this.ROL === 'SuperSU' || this.ROL === 'Administrador') ? info.password : '********';
if(this.SUCURSAL === info.sucursal && this.ROL === 'Gerente') mostrar = info.password
```

La función `confidencial()` mostraba la contraseña en texto plano en un `Swal.fire()` para roles SuperSU, Administrador y Gerente:
- Viola OWASP A02 (Cryptographic Failures) — las contraseñas nunca deben ser recuperables ni mostrables
- Si el backend almacena hashes, el hash se muestra en pantalla (vector rainbow table)
- Si el backend almacena texto plano, la exposición es directa
- El campo `info.password` se propaga desde Firebase Realtime Database al frontend  
**Corrección aplicada:**
```typescript
// DESPUÉS (corregido)
const mostrar = '********';
```

**Segunda corrección aplicada:** Campo `password` eliminado del mapping en `accion()` — ya no se propaga al `dataSource` del componente.  
**⚠️ Acción pendiente (no código):**
1. Verificar Firebase Realtime Database Security Rules
2. Determinar si las contraseñas en Firebase RTDB son texto plano o hashes
3. Considerar eliminar el campo `password` del nodo `usuarios` en Firebase RTDB  
**Estado:** ✅ Corregido en sesión 4 (display + data mapping)

---

## ⚠️ VULNERABILIDADES ALTAS (Prioridad 1)

### A-1 · Paquetes de React en proyecto Angular (contaminación de bundle)
```json
"@radix-ui/react-icons": "^1.3.2",
"lucide-react": "^0.525.0",
"@material-ui/core": "^4.12.4"
```
Estos tres paquetes son **exclusivamente para React** y no funcionan en Angular. Sin embargo:
- Están listados en `dependencies` (no devDependencies)
- Se instalan en producción, aumentando el tamaño del disco
- Pueden confundir herramientas de análisis de dependencias  
**Corrección aplicada:** Eliminados del `package.json`.  
**Estado:** ✅ Corregido en este análisis

---

### A-2 · `pdfkit` en frontend Angular (paquete Node.js-only)
`pdfkit ^0.13.0` es un paquete diseñado exclusivamente para Node.js. No puede ejecutarse en el browser. Su presencia en `dependencies` genera builds fallidas o bundles con polyfills innecesarios.  
**Corrección aplicada:** Eliminado del `package.json`.  
**Estado:** ✅ Corregido en este análisis

---

### A-3 · `cors` como dependency en frontend
El paquete `cors ^2.8.5` es un middleware de Express para servidores Node.js. No tiene ningún efecto en un frontend Angular y nunca debería estar en `dependencies`.  
**Corrección aplicada:** Eliminado del `package.json`.  
**Estado:** ✅ Corregido en este análisis

---

### A-4 · Typo `"boostrap": "^2.0.0"` + Bootstrap duplicado
```json
"boostrap": "^2.0.0",   ← typo, instala un paquete distinto
"bootstrap": "^5.3.7",  ← el correcto
```
`boostrap` (sin 't' extra) es un paquete diferente de npm, no el Bootstrap real. Esto instala código desconocido de terceros.  
**Corrección aplicada:** Eliminado `boostrap` (typo).  
**Estado:** ✅ Corregido en este análisis

---

### A-5 · `postinstall: ngcc` — obsoleto desde Angular 13+
```json
"postinstall": "ngcc"
```
`ngcc` (Angular Compatibility Compiler) fue eliminado en Angular 16. En Angular 13 ya causa advertencias. Este script falla en versiones modernas de Angular y ralentiza la instalación.  
**Corrección aplicada:** Eliminado del `scripts`.  
**Estado:** ✅ Corregido en este análisis

---

### A-6 · `angularfire2 v5` + `@angular/fire v7` — duplicado e incompatible
```json
"angularfire2": "^5.4.2",    ← legacy (abandonado)
"@angular/fire": "^7.3.0",   ← moderno
```
`angularfire2` es el nombre legacy del paquete renombrado a `@angular/fire`. Tener ambos causa conflictos de módulos y bundle duplicado del SDK de Firebase.  
**Corrección aplicada:** Eliminado `angularfire2`.  
**Estado:** ✅ Corregido en este análisis

---

### A-7 · FullCalendar con versiones mezcladas (v5 y v6)
```json
"@fullcalendar/core": "^6.1.8",      ← v6
"@fullcalendar/angular": "^5.11.5",  ← v5
"@fullcalendar/daygrid": "^5.11.5",  ← v5
```
`@fullcalendar/core v6` es incompatible con `@fullcalendar/angular v5`. Esto produce errores en runtime al intentar usar el calendario.  
**Estado:** ⬜ Unificar todas las dependencias de FullCalendar a v5 o v6

---

### A-8 · `jquery ^3.6.4` en proyecto Angular
jQuery es incompatible con la arquitectura de detección de cambios de Angular y es el vector de ataque XSS #1 en aplicaciones web. Su uso en Angular destruye el modelo de componentes.  
**Impacto:** XSS a través de manipulación directa del DOM.  
**Estado:** ⬜ Reemplazar todos los usos con Angular APIs nativas

---

### A-9 · `sheetjs ^2.0.0` — nombre de paquete incorrecto
```json
"sheetjs": "^2.0.0",
"xlsx": "^0.18.5"
```
`sheetjs` en npm no es el SheetJS real (que se publica como `xlsx` o `@sheet/core`). Está instalando un paquete desconocido. Además `xlsx ^0.18.5` ya tiene el paquete correcto.  
**Corrección aplicada:** Eliminado `sheetjs` (paquete incorrecto).  
**Estado:** ✅ Corregido en este análisis

---

## 📊 VULNERABILIDADES MEDIAS (Prioridad 2)

### M-1 · `auth.service.ts` — Firebase ID token guardado en `localStorage` en texto plano
**Archivo:** `src/app/services/auth.service.ts:67,75`

```typescript
localStorage.setItem('token', idToken);          // ← plaintext
localStorage.setItem('tokenTemporal', idToken);  // ← plaintext
```

El Firebase ID token se almacena sin cifrar en `localStorage`, mientras que `accessToken` y `refresh_token` sí se guardan cifrados con AES. Inconsistencia que expone el Firebase ID token a:
- XSS — cualquier script inyectado puede leer `localStorage.getItem('token')`
- Extensiones de navegador maliciosas con acceso al storage  
**Corrección recomendada:**
```typescript
// Opción mínima: cifrar igual que los otros tokens
localStorage.setItem('token', this._security.servicioEncriptado(idToken));
// Opción correcta: migrar a Firebase Auth sessions nativas (HttpOnly cookies)
```
**Estado:** ⬜ Pendiente

---

## 📊 PROBLEMAS DE RENDIMIENTO

### P-1 · Bundle enormemente inflado por dependencias no usadas
Estimación de dependencias innecesarias en el bundle:
| Paquete | Peso estimado |
|---|---|
| `@radix-ui/react-icons` | ~400KB |
| `lucide-react` | ~2MB |
| `@material-ui/core v4` | ~1.5MB |
| `pdfkit` (Node polyfills) | ~500KB |
| `angularfire2` | ~300KB |
| `jquery` | ~87KB |
| `sheetjs` (incorrecto) | ~?KB |
| **Total estimado eliminable** | **~4.8MB** |

### P-2 · Angular 13 sin Ivy completo y sin standalone components
Angular 13 usa NgModule obligatorio. La migración a Angular 21 con standalone components reduce el bundle inicial ~20-30% y elimina la necesidad de `ngcc`.

### P-3 · TypeScript 4.6.2 — no soporta optimizaciones modernas
TypeScript 4.6 no tiene acceso a las optimizaciones de tipos de TS 5.x que permiten mejor tree-shaking al compilador de Angular.

---

## 🏗️ HOJA DE RUTA

### Fase 0 — Seguridad Inmediata (HOY) ✅
1. ✅ Eliminar `clave_secreta` de Stripe de los archivos de entorno
2. ✅ Eliminar paquetes de React (`@radix-ui/react-icons`, `lucide-react`, `@material-ui/core`)
3. ✅ Eliminar `pdfkit`, `cors`, `boostrap` (typo), `angularfire2`, `sheetjs`
4. ✅ Eliminar `postinstall: ngcc`
5. ✅ Corregir todos los guards: `auth`, `guard-cliente`, `guard-cliente2`, `supersu`, `info-taller` → `router.createUrlTree()`
6. ✅ `auth.service.ts`: `loginV1` GET → POST, `logout` → `router.navigate`, `setSeconds` bug, eliminar `decPassword`
7. ✅ `stripe.service.ts`: URLs producción/dev invertidas corregidas, `console.log` removidos
8. ✅ `encriptado.service.ts`: `cadenaEncriptamiento` hardcodeada → `environment.aesKey` (C-6)
9. ✅ `usuarios.service.ts`: `decPassword` hardcodeada eliminada, `console.log` eliminado
10. ✅ `emails.service.ts`: Email hardcodeado → `environment.senderEmail`, bug `txtSaludos`
11. ✅ `environment.ts` / `environment.prod.ts`: Campos `senderEmail` y `aesKey` agregados
12. ✅ Batch `console.log` activos eliminados en servicios y componentes
13. ✅ **Sesión 4** — `pages/inicio`: credenciales reales en `pruebaCorreo()` → datos ficticios
14. ✅ **Sesión 4** — `pages/usuarios`: **C-8** — `confidencial()` mostraba `info.password` → `'********'` siempre
15. ⬜ **Auditar Firebase RTDB nodo `usuarios`**: determinar si almacena passwords en texto plano
16. ⬜ **Firebase Security Rules**: nodo `usuarios` debe restringirse por `uid`/`rol`
17. ⬜ **Rotar la Stripe Secret Key** desde el dashboard de Stripe
18. ⬜ **Rotar `aesKey` a 32+ chars aleatorios** en `environment.prod.ts`
19. ⬜ Mover lógica de pagos con Stripe al backend
20. ⬜ Rediseñar flujo `newCliente` — nunca enviar contraseñas en email (C-7)

### Fase 1 — Limpieza de Dependencias (Semana 1)
21. ⬜ Unificar FullCalendar a una sola versión (recomendado v6)
22. ⬜ Eliminar jQuery — auditar usos y reemplazar
23. ⬜ Decidir: `crypto-js` vs Web Crypto API nativa (más segura)
24. ⬜ Verificar Firebase Security Rules son restrictivas

### Fase 2 — Migración Angular (Sprint dedicado)
25. ⬜ Migrar Angular 13 → Angular 21
26. ⬜ Migrar NgModules → Standalone Components
27. ⬜ Migrar TypeScript 4.6 → 5.9
28. ⬜ Migrar `@angular/fire v7` → v18
29. ⬜ Migrar `zone.js ~0.11.4` → `^0.15.0`

### Fase 3 — Modernización (Post-migración)
30. ⬜ Migrar guards a `CanActivateFn` (functional guards de Angular 15+)
31. ⬜ Implementar `@angular/pwa` para capacidades offline
32. ⬜ Configurar lazy loading en todas las rutas pesadas
33. ⬜ Auditar accesibilidad con `@axe-core/playwright`

---

## 📦 DEPENDENCIAS — ESTADO COMPLETO

| Paquete | Estado | Acción |
|---|---|---|
| `@angular/*` v13 | 🔴 EOL 3 años | **Migrar a v21** |
| `typescript` 4.6.2 | 🔴 Obsoleto | **Actualizar a 5.9** |
| `zone.js` ~0.11.4 | 🔴 Obsoleto | Actualizar a ^0.15 |
| `@angular/fire` v7 | ⚠️ Obsoleto | Actualizar a v18 |
| `angularfire2` v5 | 🔴 Abandonado | **Eliminar** |
| `firebase` v10.7 | ⚠️ v11.x disponible | Actualizar |
| `jquery` v3.6.4 | 🔴 No compatible con Angular | **Eliminar y reemplazar** |
| `@radix-ui/react-icons` | 🔴 React-only | **Eliminar** |
| `lucide-react` | 🔴 React-only | **Eliminar** |
| `@material-ui/core` v4 | 🔴 React-only + EOL | **Eliminar** |
| `pdfkit` | 🔴 Node-only | **Eliminar** |
| `cors` | 🔴 Server-only | **Eliminar** |
| `boostrap` (typo) | 🔴 Paquete incorrecto | **Eliminar** |
| `sheetjs` | 🔴 Paquete incorrecto | **Eliminar** |
| `@fullcalendar/*` | ⚠️ Versiones mezcladas | Unificar a v6 |
| `crypto-js` v4.1.1 | ⚠️ Revisar CVEs | Evaluar Web Crypto API |
| `moment` v2.29.3 | ⚠️ Deprecado | Migrar a date-fns o Luxon |
| `sweetalert2` v11 | ✅ OK | — |
| `bootstrap` v5.3.7 | ✅ OK | — |

---

## 🔧 PNPM — Estado de Migración

| Item | Estado |
|---|---|
| `pnpm-lock.yaml` presente | ✅ |
| Scripts usan `ng` (via pnpm) | ✅ |
| `engines.pnpm` declarado | ⬜ Agregar |
| `engines.node` declarado | ⬜ Agregar |

**Agregar a `package.json`:**
```json
"engines": {
  "node": ">=22.0.0",
  "pnpm": ">=9.0.0"
}
```

---

## ✅ CHECKLIST DE VERIFICACIÓN

- [ ] **Stripe secret key rotada** en dashboard.stripe.com (obligatorio — ya fue expuesta)
- [ ] Cero secret keys en archivos de entorno Angular
- [ ] Firebase Security Rules revisadas y restrictivas
- [ ] `ng build --configuration production` completa sin errores
- [ ] `pnpm audit` ejecutado sin vulnerabilidades críticas
- [ ] Bundle size analizado con `webpack-bundle-analyzer`
- [ ] FullCalendar en versión unificada
- [ ] `auth.guard.ts` actualizado y probado
- [ ] jQuery eliminado sin regresiones
- [ ] Sin paquetes de React en el proyecto

---

> ⚠️ **ACCIÓN URGENTE:** La `clave_secreta` de Stripe (`sk_test_XXXX...`) **debe rotarse INMEDIATAMENTE** desde https://dashboard.stripe.com/apikeys si este código ha sido subido a cualquier repositorio o sistema de control de versiones. Un atacante con acceso a esa key puede realizar operaciones financieras en tu nombre.

---

*Generado por análisis arquitectónico — Estándares OWASP 2025, Angular Security Guide 2026, PCI-DSS para integración Stripe*
