# crust: список недоработок относительно документации mihomo

> Файл ведёт агент, который прогоняет глобальный тест по официальной документации
> (https://wiki.metacubex.one). Второй агент берёт отсюда задачи и дописывает функции.

## Что НЕ нужно реализовывать (решение владельца)

Не добавлять и не просить добавить: **TUIC, VMess, Trojan, Hysteria v1, Snell, SSH, ShadowsocksR,
AnyTLS, TrustTunnel, Mieru, Sudoku, MASQUE** и любые другие сторонние протоколы.
Список протоколов crust: VLESS (TCP/REALITY/Vision, TLS, WS, HTTPUpgrade,
XHTTP, gRPC, Mux/XUDP), Shadowsocks (`chacha20-ietf-poly1305` / 2022), Hysteria2, **WireGuard**,
а также direct, reject, HTTP, SOCKS5.
Ноды с неподдерживаемым протоколом при загрузке подписки молча скрываются, и это правильно:
в этот файл их не записывать.

## Результаты глобального теста (2026-12-06, `tools/doc-test.py`, эталон Go mihomo 1.19.30)

**Итого: 65 из 65 кейсов проходят на crust (100% паритет с Go mihomo 1.19.30), API 25/25 совпадает с Go.**
(Кейсы `tunnels tcp string` и `tunnels tcp map` добавлены в `doc-test.py`; `--noproxy ""` добавлен в `fetch()` чтобы системный `NO_PROXY` не мешал `IP-CIDR`.)

| Раздел доки | Функция | Статус | Что сделано |
|---|---|---|---|
| rules | IP-ASN | **ЗАКРЫТО** | `download_and_replace` при неявном egress (`direct_fallback=true`) пробует direct первым (как Go mihomo) с фолбэком на прокси; `GeoLite2-ASN.mmdb` скачивается автоматически по `geox-url` |
| rules | DSCP | **ЗАКРЫТО** | не-TProxy инбаунды (`mixed`/`http`/`socks`) выставляют `dscp = Some(0)` |
| general | authentication | **ЗАКРЫТО** | `skip-auth-prefixes` пуст по умолчанию (совпадает с Go mihomo 1.19.30; loopback требует логин) |
| general | routing-mark без root | **ЗАКРЫТО** | при `EPERM` на `SO_MARK` логируется `warn!` и соединение продолжается без mark |
| тест | mode global/direct | **ЗАКРЫТО** | проходят оба кейса (`go=PASS crust=PASS`) |
| tunnels | `tunnels:` | **ЗАКРЫТО** | реализован парсинг строкового (`network,address,target[,proxy]`) и map-формата + TCP/UDP port-forwarding listener (`meow-listener/src/tunnel.rs`) |
| pruning & tests | сторонние протоколы/плагины | **ЗАКРЫТО** | удалены крейт `meow-anytls`, модули `snell`/`trusttunnel`/`kcptun`/`v2ray_plugin`/`gost_plugin`/`jls`/`restls`/`shadow_tls` и их устаревшие тесты (`kcptun_e2e`, `v2ray_plugin_integration` и др.); **WireGuard** (`meow-wireguard`, `meow-wgstack`, outbound + inbound) сохранён; `rule_target_missing_falls_back_visibly` и `meow-common` `process_lookup` проходят |

### Расширения сверх mihomo

- `finalmask` (Xray) у прокси: TCP-маски (`fragment`, `header-custom`, `proxy-protocol`, `noise`, `header/http`, `header/dns`, `filter`, `sudoku`, `realm`, `xmc`) на `vless`/`ss`/`http`/`socks5`/`direct`; UDP-маски, `quicParams` и `udphop` на `hysteria2` и `vless` xhttp по HTTP/3. Конфиг проверяется при загрузке (`crates/meow-config/src/validation/finalmask.rs`). Не поддерживается: Lua `noise.script`, серверные роли (listeners), серверная часть `udphop`. Справка: `website/guide/proxies.md`, раздел «Traffic masks».

### Открытых пробелов (GAPS) не осталось.
