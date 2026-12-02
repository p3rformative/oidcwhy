# oidcwhy: investigación previa (I+D, 26 nov 2026)

<!-- Sanitized copy of the pre-repository research (26 Nov 2026, America/Mexico_City). Local paths and personal notes were removed. -->


> Investigación de solo lectura. No se creó repo ni se publicó nada. Las fuentes se consultaron el 26 nov 2026 (America/Mexico_City). Las cifras de GitHub salen de la API (`reactions`, `comments`, `stargazers_count`, `total_count`) con `gh` ese día.

**Idea en una línea:** dado un workflow de GitHub Actions y la trust policy (`assume_role_policy`) de un rol de AWS, decir *por qué* `AssumeRoleWithWebIdentity` falla (o por qué pasa cuando no debería), job por job, con el claim exacto que no coincide y el arreglo mínimo. Además, hace lint de las dos piezas juntas.

---

## 1. Problema concreto y usuarios

**El problema.** Cuando un workflow de GitHub Actions no puede asumir un rol de AWS, el usuario ve un solo mensaje: `Could not assume role with OIDC: Not authorized to perform sts:AssumeRoleWithWebIdentity`. Ese error no dice qué claim falló. Las causas reales son muchas y distintas:

- El `sub` cambia de forma según el contexto. Incluye `environment:<nombre>` si el job usa un environment, `pull_request` en eventos de PR, o `ref:refs/heads/<rama>` en los demás casos. Además, los `:` dentro de valores se codifican como `%3A` ([GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)). Hay un caso real en [configure-aws-credentials#454](https://github.com/aws-actions/configure-aws-credentials/issues/454) (19 👍, 17 comentarios) y otro en [#1238](https://github.com/aws-actions/configure-aws-credentials/issues/1238) (6 comentarios).
- **Cambio de formato del `sub` en 2026 (el disparador más fuerte).** Desde el 15 jul 2026, los repos nuevos y los repos renombrados o transferidos emiten `repo:owner@OWNER_ID/repo@REPO_ID:...` ([GitHub changelog, 23 abr 2026, actualizado 10 jun 2026](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/)). Las trust policies escritas con el formato anterior empiezan a fallar con el mismo error genérico. Hay reportes en [#1888](https://github.com/aws-actions/configure-aws-credentials/issues/1888) (repo nuevo, 15 jul 2026) y [#1938](https://github.com/aws-actions/configure-aws-credentials/issues/1938) (repo renombrado; el autor tardó en entender el `@123456`). El README oficial de la action ya avisa que, si la trust policy usa el formato viejo y el repo emite el nuevo, `AssumeRoleWithWebIdentity` falla ([README, sección *Immutable subject claims*](https://github.com/aws-actions/configure-aws-credentials#immutable-subject-claims)).
- Errores de operadores: `StringEquals` con `*` (el asterisco se toma literal), `ForAllValues:` en un Allow (que devuelve verdadero si el claim falta) y mayúsculas o minúsculas que no coinciden en el `sub`. El README de la action advierte contra `ForAllValues:` en Allow. El problema de mayúsculas lo reporta un comentario en [#1093](https://github.com/aws-actions/configure-aws-credentials/issues/1093).
- Síntomas que confunden: hay quien reporta que un rol con "github" en el nombre falla ([#953](https://github.com/aws-actions/configure-aws-credentials/issues/953) con 10 reacciones, [#1093](https://github.com/aws-actions/configure-aws-credentials/issues/1093) con 12). El README dice "Naming your role "GitHubActions" has been reported to not work". Otros comentarios del mismo hilo dicen que el problema real era la condición. Es un buen ejemplo de diagnóstico a ciegas.

**El lado de seguridad (pasar cuando no debería).** [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/exploring-github-to-aws-keyless-authentication-flaws/) (27 jul 2023, actualizado 18 jun 2025) juntó "over 500 unique role ARNs from over 275 unique AWS accounts" desde workflows públicos y pudo asumir roles que no validaban `sub`. Desde junio de 2025, AWS bloquea crear roles con ese patrón vulnerable, pero los roles que ya existían siguen igual. La [documentación de IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html) confirma que IAM revisa que `token.actions.githubusercontent.com:sub` exista y que no sea "solely a wildcard character (* and ?) or null", y que lo revisa al crear o actualizar la trust policy. *Inferencia, sin verificar contra IAM:* valores como `repo:*` o `repo:miorg*` no son "solo comodín", así que esa validación probablemente no los atrapa. [oidc-trust-lint](https://github.com/dhivagar29/oidc-trust-lint) los marca como críticos. Además, [HCSEC-2023-26](https://discuss.hashicorp.com/t/hcsec-2023-26-terraform-s-handling-of-duplicate-map-keys-in-configurations-may-have-security-implications/57613) (24 ago 2023) documenta un fallo de Terraform: con `jsonencode` y claves de mapa duplicadas, todas las condiciones menos la última se reemplazan sin aviso. Eso le pasó a un rol de UK GDS según Datadog.

**Cuánta gente lo pide (evidencia):**

| Señal | Dato | Dónde |
|---|---|---|
| Issues y PRs en GitHub con la frase exacta `"Not authorized to perform sts:AssumeRoleWithWebIdentity"` | 1,889 (`total_count` de la búsqueda) | GitHub search API |
| Menciones de `AssumeRoleWithWebIdentity` en issues y PRs creados desde el 15 jul 2026 | 5,820 en unos 4.4 meses, contra 2,699 entre el 1 ene y el 14 jul 2026 (unos 6.5 meses) | GitHub search API. *Advertencia: `total_count` es aproximado e incluye ruido (repos generados, bots). No prueba que la causa sea el `sub` inmutable; solo coincide en el tiempo.* |
| Pregunta canónica sobre OIDC y session tags | [configure-aws-credentials#419](https://github.com/aws-actions/configure-aws-credentials/issues/419): 106 👍, 48 comentarios | GitHub |
| Error de thumbprint (histórico) | [#357](https://github.com/aws-actions/configure-aws-credentials/issues/357): 105 👍, 96 comentarios | GitHub (ya no aplica: el README dice que el thumbprint "is no longer necessary") |
| Error genérico, repetido | [#1137](https://github.com/aws-actions/configure-aws-credentials/issues/1137) (22 👍, 15 comentarios), [#318](https://github.com/aws-actions/configure-aws-credentials/issues/318) (14 👍, 17), [#306](https://github.com/aws-actions/configure-aws-credentials/issues/306) (15 👍, 39), [#454](https://github.com/aws-actions/configure-aws-credentials/issues/454) (19 👍, 17), [#1358](https://github.com/aws-actions/configure-aws-credentials/issues/1358) (5 reacciones, 10 comentarios) | GitHub |
| Soporte del formato inmutable en Terraform | [terraform-provider-github#3548](https://github.com/integrations/terraform-provider-github/issues/3548): 57 👍, abierto desde el 17 jul 2026 | GitHub |
| La ruptura llega a otros consumidores de OIDC | [vercel/vcr-action#19](https://github.com/vercel/vcr-action/issues/19) (nov 2026), más PRs del tipo "Fix deploy role trust: use GitHub immutable OIDC subjects" en repos chicos | GitHub |
| Stack Overflow | [66405794](https://stackoverflow.com/questions/66405794/not-authorized-to-perform-stsassumerolewithwebidentity-403): score 36, unas 102,700 vistas (es IRSA/EKS, no Actions). [37814997](https://stackoverflow.com/questions/37814997/accessdenied-not-authorized-to-perform-stsassumerolewithwebidentity): score 26, unas 84,300 vistas (Cognito) | API de Stack Exchange (cuota baja; solo el top 10 por votos) |
| Hacker News | 11 resultados para `AssumeRoleWithWebIdentity`. La historia "[Most GitHub Actions OIDC trust policies allow any repo to assume AWS IAM roles](https://news.ycombinator.com/item?id=47410381)" (17 mar 2026) tiene 2 puntos | API de Algolia HN |

**Usuarios:** (1) equipos de plataforma o DevOps que dan de alta repos nuevos en AWS (desde julio de 2026, todo repo nuevo usa el formato inmutable); (2) quien hereda roles creados antes de junio de 2025 y quiere auditarlos; (3) security o AppSec que revisa los PR que tocan `.github/workflows` o `aws_iam_role`; (4) a futuro, equipos de EKS con IRSA (la pregunta de SO con más vistas es IRSA).

---

## 2. Requisitos del MVP

### Funcionales
1. **`oidcwhy explain`**: recibe uno o más workflows (`.github/workflows/*.yml`), una trust policy (JSON crudo, salida de `aws iam get-role` o `terraform show -json`) y datos del repo (`owner`, `repo`, IDs opcionales y si usa el `sub` inmutable). Por cada combinación de job × trigger × environment × ref, predice los claims (`sub`, `aud` y los claims que AWS evalúa), evalúa las sentencias y devuelve **ALLOW/DENY** con la primera condición que falla, el valor esperado frente al obtenido y un arreglo mínimo (diff de la trust policy).
2. **`oidcwhy explain --claims claims.json`**: usa claims reales en vez de predichos, ya sea el payload decodificado de [actions-oidc-debugger](https://github.com/github/actions-oidc-debugger) o un evento de CloudTrail. Así diagnostica una falla concreta. Nunca acepta ni guarda el JWT firmado completo; si se le pasa uno, solo decodifica el payload y descarta la firma.
3. **Modelo del `sub`**: formato por defecto, formato inmutable (`owner@id/repo@id`), plantillas personalizadas con `include_claim_keys` y `context`, y codificación de `:` como `%3A` ([GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)). Opcionalmente lee `sub_claim_prefix`, `use_immutable_subject` e `include_claim_keys` de `GET /repos/{owner}/{repo}/actions/oidc/customization/sub` ([REST](https://docs.github.com/en/rest/actions/oidc)) cuando hay token.
4. **Evaluador de condiciones (subconjunto de IAM)**: `StringEquals`, `StringLike`, `StringNotEquals`, `StringNotLike`, la variante `IgnoreCase`, los prefijos `ForAnyValue:` y `ForAllValues:`, `Null`, sentencias Deny y varios principals. Las claves admitidas son las que AWS documenta para GitHub: `aud`, `sub`, `amr` (Default) y `actor`, `actor_id`, `job_workflow_ref`, `repository`, `repository_id`, `repository_owner_id`, `workflow`, `ref`, `environment` y `enterprise_id` ([IAM condition keys, pestaña GitHub](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html), a partir del [anuncio del 2 feb 2026](https://aws.amazon.com/about-aws/whats-new/2026/01/aws-sts-supports-validation-identity-provider-claims/)).
5. **Lint conjunto (workflow + policy)**, con reglas iniciales:
 - `sub` ausente, `repo:*`, comodín en el segmento del owner, o `repo:org/*` (severidad configurable).
 - `ForAllValues:` en un Allow; `StringEquals` con `*` o `?`.
 - Formato de `sub` que no corresponde al repo (legado frente a inmutable). Es el caso de #1888 y #1938.
 - Política basada solo en nombres mutables (AWS recomienda usar `repository_id`, `repository_owner_id` y `actor_id`).
 - Job con `id-token: write` y trigger `pull_request_target` o `workflow_run` contra un rol que acepta ese `sub`.
 - Workflow que usa `environment:` y una política que exige `ref:` (nunca coincide), o al revés.
 - Clave de condición que AWS no documenta para GitHub (por ejemplo `event_name`, que GitHub sugiere filtrar para Dependabot pero que no aparece en la tabla de AWS). *Sin verificar qué hace STS con una clave no soportada; la regla solo avisa.*
 - Claves duplicadas en `jsonencode` dentro de HCL (HCSEC-2023-26), cuando la entrada es HCL.
6. **Salidas**: texto legible, JSON y SARIF (para Code Scanning). Códigos de salida: 0 = OK, 1 = hallazgos, 2 = error de entrada.
7. **GitHub Action** que corre en PRs que tocan `.github/workflows/**` o `*.tf`, sin credenciales de AWS.

### No funcionales
- **Offline por defecto**: no necesita credenciales de AWS ni de GitHub. Las llamadas a la API son opcionales y de solo lectura.
- **Determinista**: misma entrada, misma salida. Nada de LLM en el veredicto.
- **Privacidad**: nunca imprime un JWT completo ni lo escribe a disco. Los claims sensibles (actor, IDs) se pueden redactar con `--redact`. El README de configure-aws-credentials advierte que "the claim values may be sensitive".
- **Rendimiento**: menos de 1 s para un repo con unos 50 workflows; un solo binario sin dependencias de runtime.
- **Explicabilidad**: cada veredicto cita la sentencia, la condición y el claim. Cada regla enlaza a la doc oficial.
- **Honestidad**: si el evaluador no soporta un operador, el resultado es `UNKNOWN`, nunca ALLOW.

---

## 3. Arquitectura y lenguaje sugerido

**Lenguaje: Go.**
- Distribuye un binario estático y se empaqueta fácil como GitHub Action (Docker o binario descargado).
- El parser de workflows de [actionlint](https://github.com/rhysd/actionlint) (MIT, Go) expone `func Parse(b []byte) (*Workflow, []*Error)` en `parse.go`. Eso evita escribir otro parser de YAML para Actions.
- HCL para el lint de `jsonencode`: `hashicorp/hcl` es Go nativo (*licencia MPL-2.0, sin verificar hoy*).
- Alternativa: Rust (como zizmor), pero hay que reimplementar el parseo de workflows. Python duplicaría lo que ya hacen Checkov y Prowler.

**Módulos:**
```
ingest/ workflows (actionlint), trust policy (JSON | get-role | tf show -json | HCL), claims reales, evento CloudTrail
claims/ predictor de claims: (repo facts × job × trigger × environment × ref × plantilla sub) → set de JWT claims
iameval/ evaluador mínimo de condiciones IAM para AssumeRoleWithWebIdentity (Allow/Deny, operadores, set operators)
explain/ primer fallo, diff esperado/obtenido, sugerencia de arreglo mínimo
lint/ reglas (ID estable, severidad, enlace a doc)
report/ text | json | sarif
action/ action.yml + entrypoint
```
**Flujo:** `ingest` → matriz de contextos (`claims`) → `iameval` por cada contexto × sentencia → `explain` y `lint` → `report`.

La parte de "por qué" es lo que lo diferencia del resto: no solo dice "inseguro", también dice "este job, con este trigger, produce `repo:acme@12/api@34:environment:prod`, y tu política exige `repo:acme/api:ref:refs/heads/main`".

---

## 4. APIs, specs y fuentes de datos

| Fuente | Para qué | Enlace |
|---|---|---|
| Referencia OIDC de GitHub (claims, formatos de `sub`, `%3A`, `sub` inmutable con `@`, plantillas) | Predictor de claims | https://docs.github.com/en/actions/reference/security/oidc |
| Discovery de GitHub (`claims_supported`, `jwks_uri`, RS256) | Lista de claims válidos | https://token.actions.githubusercontent.com/.well-known/openid-configuration |
| REST de OIDC de GitHub: `GET /repos/{owner}/{repo}/actions/oidc/customization/sub` (devuelve `use_default`, `include_claim_keys`, `use_immutable_subject`, `sub_claim_prefix`) y `GET /orgs/{org}/actions/oidc/customization/sub` | Saber el formato real del repo | https://docs.github.com/en/rest/actions/oidc |
| Changelog del `sub` inmutable | Fechas y reglas del cambio | https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/ |
| Claves de condición OIDC de IAM (Default: `amr`/`aud`/`email`/`oaud`/`sub`; pestaña GitHub: 10 claves) | Evaluador | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html |
| Anuncio de AWS: STS valida claims específicos de GitHub, Google, CircleCI y OCI (2 feb 2026) | Contexto y fecha | https://aws.amazon.com/about-aws/whats-new/2026/01/aws-sts-supports-validation-identity-provider-claims/ |
| Rol para GitHub OIDC en IAM (chequeo de `sub` al crear o actualizar) | Reglas de lint | https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html |
| API `AssumeRoleWithWebIdentity` (errores: `ExpiredToken`, `IDPCommunicationError`, `IDPRejectedClaim`, `InvalidIdentityToken`, `MalformedPolicyDocument`, `PackedPolicyTooLarge`, `RegionDisabled`) | Mapa de error → causa | https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html |
| CloudTrail para STS (registra también peticiones no autenticadas de `AssumeRoleWithWebIdentity`, "some ... might not be logged"; evento con `userIdentity.type = WebIdentityUser`, `subjectFromWebIdentityToken`, `identityProviderConnectionVerificationMethod`) | Modo de diagnóstico con evento real | https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| Trust policy de IRSA (`<provider>:sub = system:serviceaccount:<ns>:<sa>`) | Fase 2 | https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html |
| actionlint `Parse` | Parser de workflows | https://github.com/rhysd/actionlint/blob/main/parse.go |

*Sin verificar:* que en un intento **fallido** CloudTrail ponga el `sub` en `userIdentity.userName`. La doc solo muestra un evento exitoso. Un comentario en [#1358](https://github.com/aws-actions/configure-aws-credentials/issues/1358) dice haber visto en CloudTrail un `username` del tipo `repository_owner:...:repo:...:workflow:...`, y el [blog de haitmg.pl](https://haitmg.pl/blog/github-actions-oidc-aws-backdoor/) usa `userIdentity.username` como `github_subject`. Hay que confirmarlo con una prueba real (semana 3).

---

## 5. Prior art y hueco

| Herramienta | Licencia | ⭐ | Última actividad (push) | Qué cubre | Qué no |
|---|---|---|---|---|---|
| [bridgecrewio/checkov](https://github.com/bridgecrewio/checkov) (CKV_AWS_358, CKV_AWS_393) | Apache-2.0 | 9,179 | 2026-11-25 | Trust policy de GitHub OIDC en Terraform (`aws_iam_policy_document` y `aws_iam_role`): claims inseguros y orden | No mira el workflow ni explica fallos. `oidc_utils.py` (regex de repo) no cambia desde el 2025-06-26, antes del formato inmutable. *Sin verificar cómo trata `owner@id`* |
| [prowler-cloud/prowler](https://github.com/prowler-cloud/prowler) (`iam_role_github_oidc_trust_subject_restricted`) | Apache-2.0 | 15,336 | 2026-11-26 | Roles en cuenta viva: `sub` limitado a un owner | Su nota dice que solo pasa con `repo:<owner>/<repository>:...` y que `repository_owner` o subs personalizados dan FAIL. No hay workflow ni explicación de fallos |
| [zizmorcore/zizmor](https://github.com/zizmorcore/zizmor) | MIT | 7,181 | 2026-11-26 | Análisis estático de workflows | No lee trust policies de AWS |
| [rhysd/actionlint](https://github.com/rhysd/actionlint) | MIT | 4,440 | 2026-07-16 | Sintaxis y tipos de workflows | Nada de IAM. Upstream va lento (según la ronda 3) |
| [github/actions-oidc-debugger](https://github.com/github/actions-oidc-debugger) | MIT | 118 | 2025-09-22 | Imprime los claims reales del JWT dentro del runner | No compara contra la policy ni explica nada |
| [tenable/access-undenied-aws](https://github.com/tenable/access-undenied-aws) | Apache-2.0 | 271 | 2026-04-13 | Explica eventos AccessDenied de CloudTrail | AccessDenied de IAM clásico; no modela claims de GitHub OIDC (según la ronda 3; *no revisé su código para WebIdentity*) |
| [act-security-labs/iam-simulate](https://github.com/act-security-labs/iam-simulate) | **AGPL-3.0** | 107 | 2026-11-26 | Simulador IAM con explicación | Genérico. AGPL: no copiar código |
| [het-P301204/conduit](https://github.com/het-P301204/conduit) | sin licencia | 0 | 2026-09-20 | Workflow + trust policy → cadena de ataque (app web) | Orientado a ataque. No predice el `sub` por job ni diagnostica fallos legítimos; sin licencia (no se puede reutilizar) |
| [r12habh/ActionScope](https://github.com/r12habh/ActionScope) | MIT | 2 | 2026-11-22 | Workflows + IAM de Terraform → radio de impacto | Seguridad, no diagnóstico de fallos |
| [dhivagar29/oidc-trust-lint](https://github.com/dhivagar29/oidc-trust-lint) | MIT | 0 | 2026-11-10 | Reglas de lint de `sub`, `ForAllValues` y `StringEquals` con `*` | Solo la policy, sin workflow |
| [zar4t/zarvyn-trustcheck](https://github.com/zar4t/zarvyn-trustcheck) | Apache-2.0 | 0 | 2026-10-30 | Pruebas de regresión con `sub`/`aud` hipotéticos | Su README dice: "does not discover or generate subject formats" y "No inspection of GitHub workflows" |
| [trustfix/trustfix-action](https://github.com/trustfix/trustfix-action) | MIT | 0 | 2026-04-05 | Action de detección | Seguridad. Cita un escaneo de "10,000 public GitHub repositories" (*sin verificar*) |
| [aws-actions/configure-aws-credentials](https://github.com/aws-actions/configure-aws-credentials) | MIT | 3,034 | 2026-11-25 | Docs: el README ya explica el `sub` inmutable | El error sigue siendo genérico |

**El hueco.** Ya hay muchos linters de trust policy, desde Checkov y Prowler hasta varios repos de 0 ⭐ creados en 2026. Lo que nadie hace es **predecir, por job, el `sub` y los claims que producirá cada workflow (con el formato inmutable y las plantillas personalizadas) y dar un veredicto ALLOW/DENY explicado contra la trust policy real**, para el caso legítimo de "¿por qué no me deja?". En esa categoría *no encontré ninguna herramienta*. La búsqueda `AssumeRoleWithWebIdentity debug` en repos de GitHub devolvió 1 resultado, de 2022 y sin relación. El cambio de formato de julio de 2026 hace que este hueco duela justo ahora.

---

## 6. Riesgos

**Seguridad**
- Manejo de tokens: aunque duren poco, un JWT en logs o en un artifact sirve para reusarlo mientras siga vigente. Mitigación: nunca aceptar el token firmado en CI (solo el payload), redactar por defecto y no escribir nada a disco.
- Falsos "ALLOW": si el evaluador difiere de IAM, podría declarar segura una política que no lo es. Mitigación: `UNKNOWN` ante cualquier operador que no se soporte, pruebas contra STS real (sección 7) y la nota "no reemplaza a IAM Access Analyzer".
- La propia Action no debe pedir `id-token: write` ni credenciales.

**Legal y licencias**
- iam-simulate es AGPL-3.0 y conduit no tiene licencia: no copiar código de ninguno. Usar solo la doc oficial como spec.
- actionlint es MIT (compatible). Para el proyecto se sugiere Apache-2.0 o MIT.
- Las docs de AWS y GitHub se citan y enlazan, sin copiar texto largo.

**Costos**
- Uso offline: cero. Las pruebas reales contra STS necesitan una cuenta de AWS con un rol de prueba; *sin verificar* el costo exacto, aunque IAM y STS normalmente no cobran por llamada.
- La API de GitHub es opcional y está sujeta a rate limit.

**Que el proveedor lo resuelva de forma nativa (el riesgo mayor)**
- AWS podría devolver un error que diga qué condición falló, o IAM Access Analyzer podría validar trust policies contra el formato de GitHub. Hoy la API solo documenta códigos genéricos.
- GitHub ya expone `sub_claim_prefix` en la API y un toggle en Settings. Si además mostrara "tu sub para este job será X", parte del predictor perdería valor.
- Checkov y Prowler podrían agregar reglas para el formato inmutable en días. Por eso el diferenciador tiene que ser el **diagnóstico por job con el workflow**, no las reglas de lint.
- Mitigación: enfocar el producto en "explicar" (que sigue sirviendo aunque mejore el mensaje de error) y en la matriz workflow × policy, que ninguna de las dos plataformas ve completa.

---

## 7. Plan de pruebas

1. **Golden tests del predictor de `sub`**: un caso por cada ejemplo de la [doc de GitHub](https://docs.github.com/en/actions/reference/security/oidc) (environment, `pull_request`, rama, tag, `%3A`, formato inmutable, plantillas `include_claim_keys`), con el valor esperado copiado de la doc.
2. **Corpus de issues reales**: convertir en fixtures (workflow + policy → veredicto esperado) los casos de #454, #1238, #1888, #1938, #1093/#953 y HCSEC-2023-26 (en ese caso se espera "sin evidencia de causa").
3. **Tabla de verdad del evaluador**: para cada operador (`StringLike`, `IgnoreCase`, `ForAnyValue`, `ForAllValues`, `Null`, Deny), con el claim presente, ausente o multivaluado.
4. **Verdad de campo contra STS (opcional, manual, sandbox account)**: un repo de prueba con N workflows y M roles con políticas variadas. Se corren los workflows, se registra si STS dio ALLOW o DENY y se compara con la predicción de oidcwhy. Así se valida la fidelidad y se confirma qué registra CloudTrail en los fallos.
5. **Fuzz y property tests**: que nunca salga ALLOW cuando hay un operador desconocido, y que la redacción nunca deje pasar un JWT.
6. **Snapshot de SARIF** validado contra el esquema y subido a un repo de prueba privado.
7. **Rendimiento**: benchmark con unos 50 workflows y unas 20 políticas.

---

## 8. Roadmap

**MVP en 3 semanas (con 1 de colchón = 4):**
- **Semana 1, núcleo:** ingest de workflows (actionlint) y de policy JSON o `get-role`; predictor de `sub` (por defecto e inmutable); evaluador `StringEquals` y `StringLike` con Allow y Deny; `explain` en texto. Golden tests de la doc de GitHub.
- **Semana 2, lint y fidelidad:** reglas de lint (sección 2.5); `ForAnyValue`, `ForAllValues`, `IgnoreCase` y `Null`; claves de la pestaña GitHub de AWS; entrada `terraform show -json`; `--claims` (payload de actions-oidc-debugger); JSON y SARIF.
- **Semana 3, Action y verdad de campo:** GitHub Action; corpus de issues como fixtures; repo de prueba contra STS real (if a sandbox account is available); README con 3 demos (#1888, #454 y rol sin `sub`).
- **Semana 4 (colchón):** plantillas personalizadas (`include_claim_keys`) y lectura opcional de `GET .../oidc/customization/sub`; pulido y release v0.1.

**Después:**
- Lint de HCL (`jsonencode` con claves duplicadas) y comentario en el PR.
- Modo CloudTrail: `--event` con un evento real (`LookupEvents`), una vez confirmado qué campos trae un fallo.
- IRSA/EKS (`system:serviceaccount:ns:sa`), que tiene la pregunta de SO con más vistas.
- Más emisores: Terraform Cloud (`app.terraform.io:sub`), GitLab y CircleCI.
- Otras nubes: el `sub` inmutable también afecta a credenciales federadas de Azure y GCP. Esto conecta con reachwhy y fidwhy.

---

## 9. Preguntas abiertas

Actualizado el 1 dic 2026. Estas preguntas estaban también en el README; se movieron aquí cuando se rehízo el README.

1. **Alcance del MVP.** Resuelta: solo GitHub Actions → AWS. IRSA (EKS) queda para después.
2. **Lenguaje.** Resuelta: Go, como proponía la sección de arquitectura (binario estático y GitHub Action).
3. **Cuenta de AWS de pruebas.** No hay. Todo se prueba con fixtures sintéticos (cuenta `123456789012`, `example-org`). La fidelidad del evaluador queda "según la doc" hasta que exista una cuenta sandbox.
4. **API `customization/sub` desde la Action.** Abierta. Por ahora la herramienta es 100 % offline: `sub_claim_prefix` y los demás datos entran como archivo de repo facts, que el usuario puede generar con su propia sesión de `gh`.
5. **Posicionamiento.** Resuelta: el gancho es el diagnóstico de fallos ("Which claim fails, and why."); la auditoría de seguridad es valor secundario.
6. **Licencia.** Resuelta: MIT, la licencia del repositorio.
7. **Nombre.** Resuelta: `oidcwhy` se queda. El 1 dic 2026 se revisaron GitHub, crates.io, PyPI y npm, y el nombre está libre en los cuatro (crates.io, PyPI y npm devuelven HTTP 404; en GitHub el único repo con ese nombre es este).

### Lo que la revisión del 1 dic 2026 añadió al MVP

- El predictor del `sub` decide el formato con `sub_claim_prefix` o con la fecha de creación, rename o transferencia (después del 15 jul 2026), no solo con `use_immutable_subject`. Implementado; ver `docs/rules.md` (SUB-001 a SUB-006).
- Mensaje específico cuando la trust policy usa `workflow_ref` o `repo_property_*`, que no aparecen en la tabla de condition keys de IAM. Implementado; ver `docs/rules.md` (LINT-001 a LINT-004).
- Reusable workflows: el `sub` viene del caller y `job_workflow_ref` del workflow llamado. Implementado; ver `docs/rules.md` (SFX, JWR).
- `pull_request_target` bloqueado por defecto en repos públicos desde el 2 dic 2026. Implementado; ver `docs/rules.md` (LINT-001 a LINT-004).
- Cambio de diseño respecto a la sección 2: si una entrada contiene un JWT, oidcwhy la rechaza con un error claro y no la escribe en ningún sitio; ya no decodifica el payload.

---

## 10. Fuentes (consultadas el 26 nov 2026)

1. https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/: repos creados después del 15 jul 2026, y los renames o transfers posteriores, usan `repo:owner@id/repo@id`; el separador cambió a `@` el 10 jun 2026; no aplica a GHES.
2. https://docs.github.com/en/actions/reference/security/oidc: formatos de `sub` (environment, `pull_request`, rama, tag), `:` codificado como `%3A`, sintaxis inmutable `repo:OWNER@OWNER-ID/REPO@REPO-ID:...`, `event_name` = `dynamic` en Dependabot.
3. https://token.actions.githubusercontent.com/.well-known/openid-configuration: `claims_supported` (36 claims) y RS256.
4. https://docs.github.com/en/rest/actions/oidc: `GET /repos/{owner}/{repo}/actions/oidc/customization/sub` devuelve `use_default`, `include_claim_keys`, `use_immutable_subject` y `sub_claim_prefix`.
5. https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html: claves Default (`amr`, `aud`, `email`, `oaud`, `sub`) y pestaña GitHub (`actor`, `actor_id`, `job_workflow_ref`, `repository`, `repository_id`, `repository_owner_id`, `workflow`, `ref`, `environment`, `enterprise_id`), con la recomendación de usar IDs inmutables.
6. https://aws.amazon.com/about-aws/whats-new/2026/01/aws-sts-supports-validation-identity-provider-claims/: publicado el 2 feb 2026; STS valida claims específicos de GitHub, Google, CircleCI y OCI.
7. https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html: IAM exige que `token.actions.githubusercontent.com:sub` exista y no sea solo `*`/`?`/null, y lo revisa al crear o actualizar.
8. https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html: lista de errores (ExpiredToken, IDPCommunicationError, IDPRejectedClaim, InvalidIdentityToken, MalformedPolicyDocument, PackedPolicyTooLarge, RegionDisabled).
9. https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html: CloudTrail registra peticiones no autenticadas de `AssumeRoleWithWebIdentity` ("some ... might not be logged"); ejemplo de evento con `WebIdentityUser`, `subjectFromWebIdentityToken` e `identityProviderConnectionVerificationMethod` (`IAMTrustStore` o `Thumbprint`).
10. https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html: trust de IRSA con `$oidc_provider:sub = system:serviceaccount:$namespace:$service_account`.
11. https://securitylabs.datadoghq.com/articles/exploring-github-to-aws-keyless-authentication-flaws/: 27 jul 2023 (última actualización 18 jun 2025); "over 500 unique role ARNs from over 275 unique AWS accounts"; desde junio de 2025 AWS bloquea crear roles vulnerables, pero los existentes siguen expuestos.
12. https://discuss.hashicorp.com/t/hcsec-2023-26-terraform-s-handling-of-duplicate-map-keys-in-configurations-may-have-security-implications/57613: 24 ago 2023; con claves duplicadas, todas las condiciones menos la última se reemplazan sin aviso.
13. https://haitmg.pl/blog/github-actions-oidc-aws-backdoor/: 16 mar 2026 (actualizado 16 abr 2026); consulta de CloudTrail Lake que usa `userIdentity.username` como subject de GitHub (fuente secundaria).
14. https://github.com/aws-actions/configure-aws-credentials#immutable-subject-claims: el README documenta la falla con el formato legado, desaconseja `ForAllValues:` en Allow y recomienda actions-oidc-debugger; thumbprint "no longer necessary".
15. https://github.com/aws-actions/configure-aws-credentials/issues/1888: 15 jul 2026; repo nuevo falla con la policy del README; 4 reacciones.
16. https://github.com/aws-actions/configure-aws-credentials/issues/1938: 27 ago 2026; un rename rompe la condición; workaround `ForAnyValue:StringLike` con `repo:ORG@*/*`.
17. https://github.com/aws-actions/configure-aws-credentials/issues/419: 106 👍, 48 comentarios.
18. https://github.com/aws-actions/configure-aws-credentials/issues/357: 105 👍, 96 comentarios (thumbprint).
19. https://github.com/aws-actions/configure-aws-credentials/issues/1137: 22 👍, 15 comentarios.
20. https://github.com/aws-actions/configure-aws-credentials/issues/318: 14 👍, 17 comentarios.
21. https://github.com/aws-actions/configure-aws-credentials/issues/306: 15 👍, 39 comentarios (filtrar por más claims).
22. https://github.com/aws-actions/configure-aws-credentials/issues/454: 19 👍, 17 comentarios (environments cambian el `sub`).
23. https://github.com/aws-actions/configure-aws-credentials/issues/1238: 6 comentarios (environment-based workflows).
24. https://github.com/aws-actions/configure-aws-credentials/issues/953 y https://github.com/aws-actions/configure-aws-credentials/issues/1093: 10 y 12 reacciones; rol con "github" en el nombre y diagnóstico confuso.
25. https://github.com/aws-actions/configure-aws-credentials/issues/1358: 10 comentarios; un comentario cita el `username` visto en CloudTrail.
26. https://github.com/integrations/terraform-provider-github/issues/3548: 57 👍; abierto desde el 17 jul 2026.
27. https://github.com/vercel/vcr-action/issues/19: el `sub` inmutable rompe el token exchange de otro proveedor.
28. https://stackoverflow.com/questions/66405794: score 36, unas 102,700 vistas (IRSA/external-dns).
29. https://stackoverflow.com/questions/37814997: score 26, unas 84,300 vistas (Cognito).
30. https://news.ycombinator.com/item?id=47410381: 2 puntos, 17 mar 2026.
31. Prior art (metadatos de la API de GitHub el 26 nov 2026): https://github.com/bridgecrewio/checkov (más `checkov/terraform/checks/resource/aws/GithubActionsOIDCTrustPolicyOnRole.py`, CKV_AWS_393), https://github.com/prowler-cloud/prowler (más el metadata de `iam_role_github_oidc_trust_subject_restricted`), https://github.com/zizmorcore/zizmor, https://github.com/rhysd/actionlint, https://github.com/github/actions-oidc-debugger, https://github.com/tenable/access-undenied-aws, https://github.com/act-security-labs/iam-simulate, https://github.com/het-P301204/conduit, https://github.com/r12habh/ActionScope, https://github.com/dhivagar29/oidc-trust-lint, https://github.com/zar4t/zarvyn-trustcheck, https://github.com/trustfix/trustfix-action.
32. GitHub search API (`search/issues`): `"Not authorized to perform sts:AssumeRoleWithWebIdentity"` = 1,889; `"AssumeRoleWithWebIdentity" created:>=2026-07-15` = 5,820; `created:2026-01-01..2026-07-14` = 2,699.

### Límites
- La búsqueda de GitHub da `total_count` aproximado, con ruido de repos generados y bots, y la búsqueda de código tiene rate limit.
- Stack Exchange respondió con poca cuota (38–52) y una vez con "Violation of backoff parameter"; solo tengo el top 10 por votos, sin total.
- Reddit blocked JSON queries from the research environment: no hay datos de Reddit.
- HN: solo conteos de Algolia.
- No se probó nada contra AWS real: todo lo de CloudTrail en fallos y el comportamiento con claves no soportadas está **sin verificar**.
