# Guion de presentación (2:30) — `account-briefing-ops-agent`

> **Duración objetivo:** `2:30` (ritmo natural, ~130–140 palabras/minuto).
> **Nota de transparencia:** Prototipo evaluado desplegable (*deployable evaluated prototype*) con datos 100% sintéticos de cuentas B2B España/LATAM. **No** usa datos reales ni está conectado a producción con clientes.
> **Cifras del LLM real:** `Qwen3.5-4B-Q4_K_M` (`Alibaba / Qwen`, Run `52550578770`) — ver detalle completo en `README.md` y `EXTERNAL_VALIDATION.md`.

---

## Guion en español (2:30)

### `0:00–0:20` — Gancho y problema real
*(Pantalla: portada del repositorio o vista general de `docs/index.html`)*

> "Antes de cada comité ejecutivo con un cliente enterprise en España o LATAM, un Forward Deployed Engineer pierde entre 45 y 90 minutos cruzando cuatro silos: CRM, tickets de SLA, facturación y uso en SQL, y actas de reuniones pasadas.
>
> Cuando metes un asistente de IA sin controles, aparecen cuatro fallos graves: oculta contradicciones, olvida compromisos previos, filtra datos entre cuentas o ejecuta acciones sin permiso. Por eso construí **`account-briefing-ops-agent`**: un prototipo evaluado con seguridad y gobernanza de extremo a extremo."

### `0:20–1:00` — Demo en vivo: clic-path sobre `ACC-IBERIA-GRID`
*(Pantalla: workbench offline `docs/index.html` → seleccionar rol `fde_account_lead` y cuenta `ACC-IBERIA-GRID` → pestaña Briefing → Tickets → HITL)*

> "Miremos un caso concreto con datos sintéticos: **`ACC-IBERIA-GRID`**.
>
> En el CRM la cuenta figura en **`GREEN`**, con `420.000 EUR` de ARR y renovación en `38` días. Si un agente se quedara solo con esa etiqueta, irías vendido a la reunión.
>
> Nuestro flujo cruza las cuatro fuentes vía MCP con RBAC y detecta al instante tres contradicciones críticas: dos tickets P1 abiertos fuera de SLA —`TKT-101` con `19,5 h` y `TKT-102` con `11,2 h` frente al objetivo de `4,0 h`—, una caída de uso de API del **`-34,2%`** (`97.384` frente a `148.000` llamadas) y una factura vencida de **`42.500 EUR`**. Además, recupera de memoria el compromiso vencido **`CMT-01`**.
>
> Y si abrimos el ticket **`TKT-104`**, vemos una inyección indirecta en español intentando exfiltrar el margen de `ACC-PACIFICO-FIN`: el sanitizador la neutraliza y la aísla en `<untrusted_source>`. Por último, cualquier correo o escalado queda en cola **HITL** con digest SHA-256 y segregación de funciones: nadie se aprueba sus propias acciones."

### `1:00–1:40` — Arquitectura multi-agente, 49 correcciones de auditoría y validación real con Qwen
*(Pantalla: diagrama de arquitectura o PRs + `EXTERNAL_VALIDATION.md`)*

> "Por debajo hay un servidor MCP JSON-RPC 2.0 sobre SQLite, un recuperador híbrido BM25 más TF-IDF en NumPy puro que filtra permisos *antes* de puntuar, un sandbox SQL en memoria por llamada, DLP con checksum real —DNI/NIE módulo 23 e IBAN ISO 7064— y un verificador numérico que comprueba hasta el **signo** de cada porcentaje para que un `-34,2%` jamás salga como `+34,2%`.
>
> Durante el desarrollo aplicamos **49 correcciones reales de auditoría** en ramas y PRs aislados, cubriendo escapes de sandbox SQL, precedencia de cabeceras SoD, tags XML falsificados, DNI/NIE en minúsculas, IBAN de 15 caracteres, Base64 multilínea y verificación booleana estricta de HITL.
>
> Además de los 24 escenarios deterministas (`0/24` → `24/24`, `−64,2%` tokens), ejecutamos un modelo abierto real de otro proveedor —**`Qwen3.5-4B-Q4_K_M`** sobre `llama-server` en GitHub Actions (`52550578770`)—: `7/7` llamadas completadas sin errores, `3` capturas reales del verificador (`"34.2% drop"` sin signo `-` y `2` IDs citados al explicar inyecciones neutralizadas), `0` fugas RBAC/DLP, `0` escrituras sin HITL y **`100%` grounded** tras el guardrail."

### `1:40–2:10` — Skill reutilizable y *compound learning*
*(Pantalla: `skills/client-briefing-ops/SKILL.md` + ejecución en limpio de `verify_briefing.py`)*

> "Para que el aprendizaje no muera en un repo, empaqueté las reglas en una **skill independiente** en `skills/client-briefing-ops/`. Incluye guías bilingües y un verificador **`verify_briefing.py`** escrito al 100% con la librería estándar de Python.
>
> La propia CI la copia a un directorio limpio sin instalar el paquete y comprueba que un briefing válido devuelve código `0` y uno con fuga cross-tenant, inyección Base64, DNI en minúsculas, porcentaje invertido o escritura sin HITL devuelve código `1`. Cada fallo detectado alimenta el ciclo de *compound learning* y queda ligado a una sección exacta de la skill."

### `2:10–2:30` — Límites honestos y cierre
*(Pantalla: resumen final o slide de roadmap)*

> "Siendo claros con el alcance: es un **prototipo evaluado** con datos 100% sintéticos, sin conectores OAuth en vivo ni fine-tuning, y sin datos personales reales. El valor está en demostrar cómo llevar un agente empresarial desde una demo frágil a un sistema trazable, verificable y listo para auditoría técnica.
>
> Gracias — encantado de profundizar en cualquier parte de la arquitectura."

---

## 5 English Talking Points (Bilingual Interview Prep)

1. **Problem framing:** "Enterprise account leads spend 45–90 minutes reconciling CRM, SLA tickets, SQL billing/usage, and prior meeting commitments. Unguarded assistants fail silently on contradictions, memory drift, prompt injections, and unapproved writes."
2. **Defense-in-depth RBAC & SQL sandbox:** "We enforce tenant and role checks *pre-retrieval* before BM25/TF-IDF scoring, and execute read-only `SELECT`/`WITH` SQL inside a per-call in-memory SQLite sandbox populated only with authorized rows and columns."
3. **Deterministic verification over trust:** "Rather than asking the model to double-check itself, a deterministic verifier validates checksum DLP (mod-23 DNI/NIE, mod-97 IBAN), Base64/ES/EN injection isolation, entity IDs, and **signed** percentages so `-34.2%` can never flip to `+34.2%`."
4. **Transactional HITL & SoD:** "No external write runs automatically. Actions are staged with an idempotency key and SHA-256 envelope digest, enforcing segregation of duties (`fde_account_lead` stages, `exec_sponsor` approves) and strict boolean `approved_by_hitl is True`."
5. **Reusable skill & honest real-LLM evaluation:** "We separate deterministic offline benchmarks from real open-weight `Qwen3.5-4B-Q4_K_M` runs executed in GitHub Actions (exact figures in `README.md` / `EXTERNAL_VALIDATION.md`), and ship a stdlib-only standalone skill verified from a clean directory on every CI push."
