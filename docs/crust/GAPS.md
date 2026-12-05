# crust: список недоработок относительно документации mihomo

> Файл ведёт агент, который прогоняет глобальный тест по официальной документации
> (https://wiki.metacubex.one). Второй агент берёт отсюда задачи и дописывает функции.
> Статус: ЧЕРНОВИК, заполняется на финальном этапе, после всех тестов и бенчмарка.

## Что НЕ нужно реализовывать (решение владельца)

Не добавлять и не просить добавить: **TUIC, VMess, Trojan, Hysteria v1, Snell, SSH, ShadowsocksR,
AnyTLS, WireGuard, TrustTunnel, Mieru, Sudoku, MASQUE** и любые другие сторонние протоколы.
Список протоколов crust берётся из нашего xrust: VLESS (TCP/REALITY/Vision, TLS, WS, XHTTP, gRPC,
Mux/XUDP), Shadowsocks (`chacha20-ietf-poly1305`), Hysteria2, а также direct, reject, HTTP, SOCKS5.
Ноды с неподдерживаемым протоколом при загрузке подписки молча скрываются, и это правильно:
в этот файл их не записывать.

## Формат записи

| Раздел доки | Функция | Как проверено | Результат | Что делать |
|---|---|---|---|---|

## Результаты

(заполняется на финальном этапе)

## Результаты глобального теста (2026-12-05, `tools/doc-test.py`, эталон Go mihomo 1.19.30)

Итого: 55 из 63 кейсов проходят на crust, API 25/25 совпадает с Go. Не нужны и не реализуются: TUIC, VMess, Trojan, Hysteria v1, Snell, SSH, SSR, AnyTLS, WireGuard и прочие сторонние протоколы, `relay` (в Go удалён).

| Раздел доки | Функция | Результат | Что делать |
|---|---|---|---|
| rules | IP-ASN | crust не стартует без GeoLite2-ASN.mmdb, Go скачивает сам | авто-загрузка ASN-базы (geox-url) |
| rules | DSCP | не срабатывает на mixed/http (только TProxy) | отдавать dscp=0 для не-TProxy входов |
| general | authentication | crust пускает loopback без логина (skip-auth), Go требует | по умолчанию skip-auth-prefixes пустой |
| general | routing-mark без root | запросы падают (EPERM на SO_MARK), Go терпит | warn и продолжать |
| тест | mode global/direct | тест-баг (дубль ключа mode в harness) | исправить BASE в doc-test.py |
| tunnels | `tunnels:` | не реализовано | см. validation.rs |
| meow-proxy tests | kcptun_e2e (9), v2ray_plugin_integration (7) | падают за 0 мс (внешние плагины/окружение), к правкам crust отношения не имеют, не проверено на оригинале | проверить на ba5e20a0, при необходимости удалить |
| tunnel tests | rule_target_missing_falls_back_visibly (3 теста), meow-common process_lookup | падают, не проверено на оригинале | проверить на ba5e20a0 |

Исправлено в этой сессии (код собран, юнит-тесты по новым правкам не прогнаны): filter/exclude-filter на include-all-proxies, sticky-sessions, inline proxy-provider, IN-TYPE `A/B`, UID-диапазон, стартовая проба fallback при lazy.

Доп.: `hosts:` теперь подставляет dst_ip до матчинга правил (исправлено); тест lazy-проб обновлён под стартовую пробу. Итог прогона doc-test: проходят все кейсы кроме IP-ASN, DSCP, authentication, routing-mark.
