# Отчёт итерации 5 — AUTH-REMOTE раунд 2 (BRIEF-5)

Дата: 2026-12-04. Workspace: `mimoza-userspace` (Rust edition 2024).
Прогон: `cargo test --workspace` = **926 хост-тестов, 0 провалов**
(итерация 4: 880; прирост +46). Boot-бинарей **×10** зелёные под
`x86_64-unknown-none`: `crt-demo`, `drv-net`, `drv-ahci`, `srv-net`,
`srv-link`, `srv-fs`, `srv-auth`, `authrem`, `kdcref`, `smoke-auth`
(новые три — этот раунд; `srv-init` дополнительно собирается с
гостевыми фичами `guest-a`/`guest-b` через `tools/build-bundle`).

## 1. По тронутым крейтам

### `abi/krbabi` (новый, 17 тестов)

| файл | что |
|---|---|
| `src/lib.rs` | DER-минимум RFC 4120: TLV definite-length, APPLICATION-теги дословно ([10] AS-REQ … [30] KRB-ERROR), one-component PrincipalName, KerberosTime (Хиннант-календарь + GeneralizedTime), EncryptedData (C‖H как opaque), LocalIdentity (ad-type −0x4D5A, DER(uid,gid,rights)), KdcReq/KdcRep/ApReq/Authenticator/KdcRepPart/PaEncTs/KrbError + round-trip/ручные байты |

**Исправления по сверке (раунд доводил чужой полуфабрикат):**
`KdcReq::decode` — or_else-баг: при TGS-обёртке [12] финальный
`r.is_empty()` спрашивал не продвинутый читатель → decode всегда None
(тест `a_tgs_req_round_trips…` не шёл). `KrbError.ctime` пинится
обязательным: универсальные теги не отличают опциональный ctime от
обязательного stime (двусмысленный шейп = отказ декодера, тест
`a_krb_error_round_trips…` закрепляет). Три теста с неверными
ручными байтами (65535 → `00 FF FF`; APPLICATION-14 длина 8, не 6;
«trailing bytes» → `is_empty`-слово вехнего декодера) исправлены —
писатель был прав, ожидания нет.
**Добавка:** `KdcReqBody::encode_bytes` (pub) — субстрат cksum:
универсальные теги держат standalone-кодирование тела идентичным
внутриобёрточному, обе стороны суммируют один поток.

### `servers/auth` (54 теста, было 45)

| файл | что | тесты |
|---|---|---|
| `netpool.rs` (фаза 0′, был готов) | NetPool/NetBook из ROLE_POOL, шов `NsCall` (real NsClient поверх ClientSession::connect_conveyed) + `NsTransport` (ленивый DIAL, дедлайн RECV_TIMEOUT_MS=500 мс, тайм-аут → E_UNREACHABLE), NET_SERVICE_BRAND в netsockabi | 6 |
| `vars.rs` | `remote_facts(window)` — словарь источника, тройка Kerberos обязательна (kdc_ip+realm+hostkey; гекс ровно 64 → иначе отказ), realm копируется в фикс-буфер REALM_MAX (lifetime-фикс раунда: `&'static str` → `[u8; 64]+len`, компиляция была сломана); `remote_from_config` + `local_default` | 12+7 |
| `remote.rs` | `FallbackGate<R: Gate, L: Gate>` генерик (было AuthrTransport-пин) + `degrade_msg` (лог-слово `auth: kdc down, local path` / `auth: authr down…` в лог-ринг); новый Kdc-фолбэк-тест | 3 |
| `kdc.rs` (новый) | `KdcTransport` (roundtrip+now_ms; real = NsTransport на лейне 88 через bridge-impl); `KdcClient::logon` — AS (PA-ENC-TS **usage 1**, соль realm‖principal) → AS-REP (usage **3**, эхо nonce) → TGS (sname host/mimoza, AP-REQ: authenticator **usage 7**, cksum req-body **6**) → TGS-REP (**8**) → сервисный билет; KRB-ERROR → BadCredential(24)/NoSuchPrincipal(6)/Refused(прочее); SKEW ±5 мин константой; `KdcGate` — Gate с SSO-крылом (не-парс креда = пароль), ticket-дешифровка ключом хоста **usage 2** → cname+ad-data → Identity | 8 |
| `sso.rs` (новый) | валидатор AP-REQ: билет именует host/mimoza@REALM → дешифровка **usage 2** → сервисный ключ → Authenticator **usage 11** → согласование cname/crealm → replay-книга (cname,ctime,cusec) фикс-массив → ad-data → Identity | (входит в 8) |
| `kdcref.rs` (новый) | эталонный KDC: таблица add(name,password→salted key,uid,gid,rights); AS — проверка PA-ENC-TS usage 1 окном ±5 мин, TGT+EncASRepPart(3); TGS — дешифровка TGT(2), authenticator(7)+cksum(6), replay-книга, сервисный билет+ad-data под ключом хоста(2), EncTGSRepPart(8); закрытый словарь ошибок {6,24}; часы параметром | (входит в 8) |
| `main.rs` | композиция по `auth.source` (4 ветки: local=FixedStore; authr=FallbackGate<RemoteGate<NsTransport>,FixedStore>; kerberos=KdcGate fail-closed; kerberos+local=FallbackGate<KdcGate,FixedStore> + лог-слово); wiring-проверки: source≠local требует NET_SERVICE_BRAND-грант + ROLE_POOL → иначе boot_fail(1); ROLE_CONFIG читается на target (default-путь документирован при отсутствии окна) | — |
| `src/bin/authrem.rs`, `src/bin/kdcref.rs` (новые бинари) | тонкие бут-бинари над host-модулями: транш + ServerLoop своей двери (датаграмм-протокол отвечает честным отказом на session-CALL) + LISTEN(8899/88) → RECV → handle → SEND_TO; ROLE_CONFIG-факты (users из auth.user.\*, кред = пароль); bump-куча как srv-auth/main | — |
| `src/bin/smoke-auth.rs` (новый бинарь) | LOGON sergey/s3cret по session-плоскости к srv-auth (asrv-грант) → вердикт-маркер через GIO-WRITE к drv-serial (gio-грант) в COM1: `AUTH-SMOKE-OK`/`AUTH-SMOKE-FAIL` | — |

Смоук Kerberos (host, in-memory пара с KdcrefServer): полный вход,
чужой пароль → BadCredential, незнакомый principal → NoSuchPrincipal,
replay-отказ AP-REQ, тайм-аут → Refused (две композиции: fail-closed /
degrade), SSO-вход по AP-REQ в кред-фрейме, вторая учётка.

### `servers/net` (13 тестов, было 11)

`abi/netsockabi`: **только v2-слова в конце таблиц** (frozen-ABI):
`NS_OP_LISTEN=6`, `NS_OP_SEND_TO=7`, `VERSION → 2`; шейперы
`listen(tag,port)` / `send_to(tag,handle,len,src)` — длина+origin
упакованы в одно слово аргумента (16 бит длина ≤1472, 48 бит
`src_ip|src_port<<32`); helpers `send_to_word/len/src`.
`servers/net/src/sockets.rs`: серверное крыло — `listen` (bind без
dst), `send_to` (aim по origin из RECV-ответа), `Entry.dst → Option`,
SEND требует aimed-лейну, SEND_TO — listen-лейну, смешение = E_BAD_ARGS;
handler-руки LISTEN/SEND_TO; тесты поверх **реального smoltcp Loopback**:
listen-лейна отвечает двум origin'ам (RECV несёт origin, SEND_TO целиком).

### `servers/init` (17 тестов, было 15)

`facts.rs`: `BootRole` вырос (Timer/Serial/DrvNet/SrvNet/SrvAuth/
Authrem/Kdcref/SmokeAuth); `BootEntry.facts: Option<&[u8]>`; BOOT_SET
под фичами `guest-a` (6 ролей) / `guest-b` (5) — образы
`include_bytes!("../images/<guest>/<bin>)`, дефолтная сборка —
честная пара с пустыми образами. `main.rs`: discovery NIC
(BDF 0:3:0 + GSI 11), `doors[]` (поднятые дети → двери сервисов),
`grants_for` на все роли (ROLE_MODULE/ROLE_CONFIG для фактов,
ROLE_SERVICE-минты сендеров с брендами nsrv/asrv/tsrv/gio),
`facts_page()` — свежий фрейм из пула + копия VarTable + RO-минт в
транш (дисциплина srv-fs). Тесты: словарь ролей, NIC-слова, бренды
стенда (кросс-крейтовые константы).

### `tools/`

| файл | что |
|---|---|
| `build-bundle/` (новый, std, 1 тест) | сборка бут-бинарей (`--target … --features boot`), VarTable-страницы из читаемых манифестов, образы в `servers/init/images/<guest>/`, пересборка init с `guest-a/guest-b`; тест прогоняет сгенерированную страницу через **реальный** `VarWindow::open` |
| `stand-facts/` (новые манифесты) | `net-a.txt` (10.0.0.1/24), `net-b.txt` (10.0.0.2/24), `auth-a.txt` (source=authr + sergey/s3cret), `authrem-b.txt` (таблица sergey) |
| `qemu-smoke.sh` (новый) | два гостя через `-netdev socket` (listen/connect :44445), virtio-net-pci на слоте 0:3 (BDF=дискавери-слову init), `-serial stdio`/лог-файлы; честные статусы (см. §5) |

## 2. Добавления в замороженные ABI / libnomad

- **netsockabi** (только добавление, v1-слова не тронуты): слова
  `NS_OP_LISTEN/NS_OP_SEND_TO`, `VERSION=2`, шейперы+хелперы
  listen/send_to/send_to_word/len/src. Тестом закреплены
  неперенумерованность v1-таблицы и VERSION=2.
- **authabi** (только добавление): `VAR_SOURCE/VAR_AUTHR_IP/
  VAR_AUTHR_PORT/VAR_KDC_IP/VAR_REALM/VAR_HOSTKEY`, словарь
  `SOURCE_*`, `enum Source` + from_name/is_remote,
  `AUTHR_PORT_DEFAULT`, `HOSTKEY_*`. Был готов с раунда.
- **libnomad**: **не тронут ни на строчку** (добавлений нет).

## 3. Ядро-пробелы и статусы

| № | статус раунда |
|---|---|
| 5 | **ждёт пула** — init честно логирует `no pool seed (PORT.md gap)`; стенд докладывает «stand ready, waiting for kernel pool seed» (статус, не провал) |
| 6 | открыт (транш для модуля 0) — без изменений |
| 8 | **шаг сборки написан**: build-bundle + stand-facts + qemu-smoke; глубинная проводка (Kit-дискавери drv-net — libdrv-раунд; Dev-реестр клейма NIC — srv-dev+FS) — остаток |

## 4. QEMU-стенд: статус и точная команда

Стенд собран и запускается; **прогон ждёт ядра с сид-капом пула
(пробел №5)** и самого образа ядра (сборка ядра — вне брифа):

```text
cd mimoza-userspace && source ~/.cargo/env
cargo run -p build-bundle -- both        # образы+факты → init (гости A/B)
tools/qemu-smoke.sh <путь-к-ядру>        # ядро — аргументом
```

Скрипт поднимает гостя B (authrem на 8899, слушающий конец
socket-кабеля) и гостя A (smoke-auth, подключающийся конец);
наблюдаемый сигнал — маркер `AUTH-SMOKE-OK`/`AUTH-SMOKE-FAIL` в
`download/qemu-stand-guest-a.log`. Текущий честный результат без
ядерного пула: init логирует `no pool seed`, скрипт выходит 0 со
словом «stand ready, waiting for kernel pool seed».

## 5. Счёт тестов по тронутым крейтам

| крейт | было | стало |
|---|---|---|
| krbabi (новый) | — | 17 |
| srv-auth | 45 | 54 |
| srv-net | 11 | 13 |
| srv-init | 15 | 17 |
| build-bundle (новый) | — | 1 |
| **весь workspace** | **880** | **926 / 0 провалов** |

Прочие крейты не тронуты; authrabi/authcore/crypto.rs (замороженные/
«не трогать») — ни строчки.
