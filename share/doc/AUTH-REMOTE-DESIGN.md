# AUTH-REMOTE-DESIGN.md — удалённая аутентификация srv-auth

Дата: 2026-12-03, обновлено 2026-12-04 (раунд 2). Статус: **ПОЛНЫЙ
БРИФ; РАУНД 2 РЕАЛИЗОВАН ПО КОДУ** (926 хост-тестов, 0 провалов;
boot-бинари ×10 зелёные + boot-bundle-шаг + QEMU-стенд): раунд 1
(сокет-плоскость srv-net, протокол AUTHR целиком + REKEY, третий Gate
с деградацией, крипто RFC 8009) плюс раунд 2 — Kerberos-клиент целиком
(krbabi + kdc.rs + sso.rs + kdcref.rs), композиция main по
`auth.source`, NSOCK v2 (LISTEN/SEND_TO), бинари authrem/kdcref/
smoke-auth, сборка стенда. QEMU-прогон ждёт сид-капа пула (PORT.md
пробел №5 — статус, не провал). Остаток — §5–§6. Заказ: обе механики —
(1) Kerberos (RFC 4120, подмножество; криптопрофиль RFC 8009), (2)
собственный протокол AUTHR (UDP/8899); FSM authcore **не трогаем** —
удалённый вход встаёт третьим `Gate`-источником рядом с локальным
FixedStore.

## 0. Что есть сегодня (опора, проверено по коду)

| элемент | где | роль |
|---|---|---|
| authcore FSM | `lib/authcore` | logon→mint→logoff, права-словарь; **не меняется ни на строчку** |
| `Gate`-шов | `authcore::Gate` (`logon(name, credential) → Projection`) | третий источник — ещё один impl |
| бренд/минт | `BUNDLE_CAP` → `Outcome::Mint{brand}` → `cap_mint(src, WRITE\|TRANSFER, brand)` | бейдж сессии — существующая механика, **никаких новых концептов владения** |
| FixedStore | `authcore::FixedStore` | локальный офлайн-источник (bootcfg: `auth.*`) |
| сокеты | srv-net: **CALL дропается** (`net: CALL dropped (sockets unfrozen)`, main.rs:435) | фаза 0 замораживает плоскость |
| пул фреймов | `ROLE_POOL` в транше srv-auth (v1: «draws nothing») | датаграммные фреймы клиента |
| крипто | sha2 0.10 (registry); hmac/aes/pbkdf2/hkdf добавляем (RustCrypto, no_std) | дайджесты есть, HMAC/AES/HKDF — теперь есть |
| RFC | 8009 (векторы App. A — в host-тесты дословно), 4120 (ASN.1 + key usages) | скачаны в work/rfc, выжимка — в крипто-модуле |

Ключевой факт: FSM однопоточен (один LOGON в полёте, одна парковка) —
диалоговые механики (HELLO→AUTH, AS→TGS) выполняются ВНУТРИ одного
`Gate::logon`-вызова, без реентерабельности FSM.

## 1. Фаза 0 — сокет-плоскость srv-net (`include/abi/netsockabi`)

**Wire (`include/abi/netsockabi`, чистый, host-тесты как у nicabi):**

```text
NS_OP_DIAL  (dst_ip, dst_port, src_port)      → handle          // bind+connect
NS_OP_SEND  (handle, len, cap=frame)          → ()             // датаграмма
NS_OP_RECV  (handle, cap=frame)               → (len, src_ip, src_port)
NS_OP_CLOSE (handle)                           → ()
NS_OP_POLL  (handle)                           → bool           // непуст ли приём
```

Сервер srv-net: таблица `handle → smoltcp udp::Socket` (feature
`socket-udp` включается), сокеты опрашиваются в главном цикле на каждом
будильнике expiry (дисциплина полла уже есть); дверь дренится не в
дроп, а через `ServerLoop::poll_once` — новое НЕблокирующее крыло
`nomad::server::ServerLoop` (порт-слой): та же сессионная механика
(CONNECT → ring → REQ|NOTIFY → DONE), один кадр за вызов. Клиентская
сторона: `ClientSession` (libnomad, как есть) + нет-пул фреймов в
srv-auth (`netpool.rs`: `MEM_ALLOC` из `ROLE_POOL` + `MEM_MAP` в окно).
KDC — UDP/88; AUTHR — UDP/8899.

Датаграмма ≤1472Б ездит conveyed-фреймом (слот кольца — только слова);
RECV пишет в фрейм вызывающего all-or-nothing (дисциплина GIO).

## 2. Фаза 1 — AUTHR (собственный протокол, UDP/8899)

**Wire (`include/abi/authrabi`, тег-эхо, как у всех abi-крейтов):**

```text
+0   magic "AUTHR1\0\0"
+8   op: 1 HELLO | 2 AUTH | 3 BIND | 4 STATUS | 5 REKEY
+16  tag (эхо в ответе, r0 корреляции)
+24  payload (op-специфичный):
  HELLO → principal (≤64Б NUL)          | resp: nonce_s (16Б)
  AUTH  → nonce_s ‖ HMAC_k(nonce_s‖t0‖counter)  | resp: статус + сессионное слово
  BIND  → сессионное слово             | resp: статус + идентичность (uid/gid/rights)
  REKEY → сессионное слово ‖ HMAC_s(newest)     | resp: новое сессионное слово
```

**Рукопожатие (2 датаграммы):** HELLO → nonce сервера; AUTH →
`HMAC_ключ(nonce_s‖t0‖counter)`, ключ = `string2key(пароль)` (тот же
RFC 8009 S2K, общий с Керберосом модуль `crypto.rs`); успех →
**сессионное слово** = `HKDF-SHA384(nonce_c‖nonce_s, info="authr-session")`
+ срок действия; BIND предявляет слово серверу → сервер минтит
(бренд-механика authcore). Счётчик — монотонный на сессию, счётчик в
окне → отказ (replay). **REKEY реализован** (переработка ограничения
v1): клиент предявляет HMAC текущим сессионным словом по новому nonce
сервера, сервер ротирует слово `HKDF(старое‖новый nonce)`; счётчик не
сбрасывается.

Никакой собственной криптографии примитивов: только HMAC/HKDF/S2K/AES
из `crypto.rs`. Эталонный сервер AUTHR — `authrem.rs` (host-модуль в
srv-auth: таблица кредов + nonce/сессии + REKEY; выделение в отдельную
задачу — QEMU-раунд).

## 3. Фаза 2 — Kerberos (RFC 4120, подмножество) + SSO

**Роли.** KDC на другой машине (эталонный KDC — `kdcref.rs`,
host-модуль; в бою — внешний). srv-auth — **клиент**: держит ключ
хоста (`host/mimoza@REALM`), НЕ пароли; пароль прилетает в
AUTH_OP_LOGON и немедленно превращается в ключ (string2key), пароль
нигде не хранится.

```text
AUTH_OP_LOGON(principal, password)
  ├─ AS-REQ  PA-ENC-TIMESTAMP (ключ = string2key(password), usage 1)
  │   AS-REP → TGT (расшифровка тем же ключом, usage 3)
  ├─ TGS-REQ sname = host/mimoza@REALM (TGT в AP-REQ-креде: authenticator
  │   usage 7, cksum req-body usage 6)
  │   TGS-REP → сервисный билет хоста (ключ сервиса = ключ хоста, usage 2;
  │   EncTGSRepPart usage 8; аутентификатор AP-REQ в SSO — usage 11)
  └─ минт: cname билета → локальная идентичность; права — из
       authorization-data (KDC кладёт в tickets) → права-словарь authcore
```

**SSO:** удалённый клиент предъявляет AP-REQ (билет `host/mimoza@REALM`
+ authenticator, зашифрован ключом хоста, usage 11) — валидация ключом
хоста (дешифровка + replay-чек authenticator) → минт по cname. В v1
AP-REQ ездит в кред-фрейме LOGON (представитель удалённого
пользователя); сетевой слушатель — поверх netsockabi позже.

**Криптопрофиль (RFC 8009, enctype 20 `aes256-cts-hmac-sha384-192`,
дословно из RFC):**

```text
string2key:  saltp  = "aes256-cts-hmac-sha384-192" | 0x00 | salt
             tkey   = PBKDF2-HMAC-SHA384(пароль, saltp, 32768, 32)
             base   = KDF-HMAC-SHA384(tkey, "kerberos", 256)
KDF-HMAC-SHA2(key, label, k): K1 = HMAC-SHA384(key, 0x00000001|label|0x00|k_BE_4Б)
             k-truncate(K1, k)
Ключи по usage (BE 4Б + байт): Kc = KDF(base, usage|0x99, 192),
             Ke = KDF(base, usage|0xAA, 256), Ki = KDF(base, usage|0x55, 192)
Шифрование: N = 16Б confounder; C = AES-256-CBC-CS3(Ke, N|P, IV=0);
             H = HMAC-SHA384(Ki, IV|C)[0..24]; шифротекст = C|H
Расшифровка: H проверяется ДО дешифровки; N отбрасывается
```

AES — крейт `aes` (RustCrypto, no_std), CBC-CS3 — свой поверх блочного
(RFC 3962 §5). Тест-векторы **App. A RFC 8009 дословно** (string2key
«password», KDF usage 2, все 4 шифрования, чексумма) — в host-тесты.

**Usage-таблица (fix раунда 2, сверено с RFC 4120 §7.5.1):** v1
дизайна ошибочно писал «PA-ENC-TIMESTAMP … usage 6» — правильные слова:
**1** PA-ENC-TS (ключ клиента), **2** Ticket (ключ сервиса = ключ
хоста), **3** EncASRepPart (ключ клиента), **6** cksum аутентификатора
в PA-TGS-REQ (ключ TGS-сессии), **7** authenticator в PA-TGS-REQ,
**8** EncTGSRepPart, **11** authenticator в AP-REQ (ключ сервиса).
Код раунда 2 идёт по этой таблице (krbabi §"key-usage table").

**Wire-кодек (`include/abi/krbabi`):** DER-минимум (явные теги, TLV,
definite-length): AS-REQ/AS-REP/TGS-REQ/TGS-REP/AP-REQ/Ticket/
EncryptedData/EncTicketPart/Authenticator/PA-ENC-TIMESTAMP/
PrincipalName/KerberosTime. Подмножество фиксируется: без cross-realm,
без referral, без preauth кроме PA-ENC-TS, без адресов. Чистый кодек,
host-тесты на байтовых фикстурах (round-trip + ручные байты).

**Офлайн-деградация:** KDC недоступен (тайм-аут ~3 попыток) →
локальный FixedStore (сегодняшний путь), в лог-ринг
`auth: kdc down, local path`. «Degrades, never dies».

## 4. Встраивание в srv-auth

```text
libexec/servers/auth/src/
  crypto.rs     string2key | KDF | HMAC/HKDF/PBKDF2 | AES-256-CBC-CS3 | enctype 20
  netpool.rs    фрейм-пул из ROLE_POOL + NetSession-клиент NS-слов
  remote.rs     RemoteGate — третий Gate: режимы (auth.mode) внутри одного logon
  authr.rs      клиент AUTHR за швом AuthrTransport
  authrem.rs    эталонный сервер AUTHR (host-модуль)
  kdc.rs        клиент AS/TGS за швом KdcTransport
  kdcref.rs     эталонный KDC (host-модуль)
  sso.rs        AP-REQ-валидатор (SSO)
```

Швы — пара «реальный + фейк» (дом-руль): реальный едет по netpool/
NetSession (только target), фейк — скриптованные диалоги для host-тестов
(in-memory пары клиент↔эталон — это и есть смоук фазы 3). Конфиг
(`ROLE_CONFIG`-факты): `auth.mode` = `local | authr | kerberos |
kerberos+local`; `auth.kdc_ip`, `auth.realm`, `auth.hostkey` (64 hex),
`auth.authr_ip`, `auth.authr_port` (8899).

## 5. План (реализовано; таблица раундов 1–2)

| фаза | что | статус |
|---|---|---|
| 0 | `include/abi/netsockabi` + `ServerLoop::poll_once` + сокеты srv-net (сервер: таблица/руки, цикл дренит вместо дропа) | **сделано (р1)** (11 тестов, smoltcp Loopback-смоук) |
| 0′ | клиентская сторона: NetSession-клиент + фрейм-пул в srv-auth (`netpool.rs`) | **сделано (р2)** (6 тестов: дисциплина пула, транспорт на фейке, тайм-аут → unreachable) |
| 0″ | NSOCK v2: `LISTEN`/`SEND_TO` — серверное крыло (ответ на произвольный origin) | **сделано (р2)** (+2 теста: listen-лейна отвечает двум origin'ам на реальном Loopback; VERSION→2, v1-слова не перенумерованы) |
| 1 | `include/abi/authrabi` (wire + REKEY) + `authr.rs` (клиент) + `authrem.rs` (эталон) + `RemoteGate`/`FallbackGate` (третий Gate + деградация) | **сделано (р1)** (полный вход на in-memory паре) |
| 1′ | клей композиции: факт `auth.source` в vars, реальный NS-транспорт в main | **сделано (р2)** (vars.rs remote_facts — 7 тестов; main — 4 ветки Gate по таблице, wiring-проверки boot_fail(1), FallbackGate генерик + Kdc-фолбэк-тест) |
| 2 | крипто RFC 8009 (string2key/KDF/Kc-Ke-Ki/AES-256-CBC-CS3/encrypt/decrypt, ВСЕ векторы App. A) | **сделано (р1)** (8 тестов — фундамент обеих механик) |
| 2′ | `include/abi/krbabi` (DER + AS/TGS/AP-REQ) + kdc.rs + sso.rs + kdcref.rs | **сделано (р2)** (krbabi 17 тестов; kdc/sso/kdcref — 8 смоук-тестов: полный вход, чужой пароль, незнакомый principal, replay-отказ, тайм-аут, SSO-вход, вторая учётка) |
| 3 | host-смоук + boot-бинари + boot-bundle + QEMU-стенд | **смоук р1+р2 сделан**; бинари authrem/kdcref/smoke-auth собираются; `tools/build-bundle.rs` + `stand-facts/` + `qemu-smoke.sh` написаны; **QEMU-прогон ждёт сид-капа пула (PORT.md №5) — статус, не провал** |

Итог раунда 2: обе механики работают целиком на эталонах (AUTHR —
р1, Kerberos AS→TGS→SSO — р2, in-memory пары), композиция main
собирает все четыре мира по факту `auth.source`, сокет-плоскость
имеет и клиентское, и серверное (v2-listen) крылья, стенд
собирается и запускается с честными статусами.

## 6. Честные ограничения (что осталось) и что переработано

**Переработано (было ограничением/ошибкой v1):**
- **REKEY реализован** (р1): ротация сессионного слова AUTHR
  HMAC-доказательством, монотонный счётчик переживает ротацию.
- **Usage-таблица исправлена** (р2): §3 v1 писал «PA-ENC-TS … usage 6»
  — правильно **usage 1** (6 = cksum аутентификатора в PA-TGS-REQ);
  код раунда 2 идёт по исправленной таблице (см. §3).
- **NSOCK v2** (р2): серверное крыло сокет-плоскости — LISTEN (bind
  без dst) + SEND_TO (ответ на произвольный origin RECV-ответа);
  v1-слова не перенумерованы (frozen-ABI), VERSION → 2.
- **Эталонные authrem/KDC — boot-задачи** (р2): тонкие бинари
  `authrem` (порт 8899) и `kdcref` (порт 88) над host-модулями —
  LISTEN → RECV → handle → SEND_TO, часы TIME_NOW, bump-куча как
  srv-auth.

**Осталось (не поднимается в этом раунде, честно):**
1. **Ключ хоста в окне ROLE_CONFIG** — читается каждым держателем окна;
   до kernel-запроса «защищённое хранилище/attest» (KERNEL-REQUESTS)
   защита = домен доверенной загрузки.
2. **Часы ±5 мин** — окна времени Kerberos требуют синхронизации; до
   NTP-фазы smoke гоняет TIME_NOW одной машины с KDC, в бою —
   документированное окно 5 мин (константа `SKEW_MS`, не магия).
3. **Секреты по проводу не ходят** (только HMAC/билеты) — выдерживает
   обе механики; шифрование КАНАЛА (IPsec) — вне v1. Конфаундер —
   HMAC ключа по часам (вывод, не сэмпл: RNG на цели — kernel-запрос).
4. **Сетевой SSO-слушатель** — AP-REQ валидируется, но слушатель UDP
   поверх netsockabi (удалённый предъявитель без локального агента) —
   следующий раунд; сейчас AP-REQ ездит в кред-фрейме LOGON.
5. **QEMU-прогон стенда** — стенд собран (`build-bundle` +
   `qemu-smoke.sh`), но ядро не минтит сид-кап пула модулю 0 (PORT.md
   пробел №5): init честно логирует `no pool seed`, скрипт докладывает
   «stand ready, waiting for kernel pool seed». Глубокая проводка
   стенда **закрыта по коду итерацией 6 (BRIEF-6)**: Kit-порт
   drv-net (транш напрямую, весь ECAM-спан + слот-математика драйвера
   — srv-serial дисциплина) и Dev-реестр клейма NIC (devreg:
   join-половина DEV_ABI, грант `devs` в srv-net); первый целевой
   прогон верифицирует и копию капа в ответе (ipc-зеркало требует
   MINT у REF-источника при копии — дом-конвенция идёт копией по
   этому же пути). Полный srv-dev + FS-цепочка — раунд целой машины.
6. **Соль etype-20** — KDC-эталон и клиент согласованы (realm‖principal
   без разделителей, RFC 4120 §4); межоперабельность с внешним KDC не
   проверялась (эталон — свой).
