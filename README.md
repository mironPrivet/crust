# CRUST

Прокси-ядро на Rust, совместимое с mihomo (Clash Meta). Форк [meow-rs](https://github.com/madeye/meow-rs).

## Что взято из `meow-rs`

- Базовый движок маршрутизации, правила, провайдеры, `dialer-proxy` и группы (`select`, `url-test`, `fallback`, `load-balance`, `relay`).
- Протоколы VLESS (включая REALITY и XTLS-Vision), Shadowsocks, Hysteria2, WireGuard, HTTP и SOCKS5.
- DNS (DoT/DoH, FakeIP, снупинг), TUN / прозрачный прокси, REST API и логбук.
- Криптобэкенд BoringSSL и поддержка ECH.

## Что было добавлено

### Отпечатки TLS / REALITY (`client-fingerprint`)

По умолчанию для стандартных значений (`chrome`, `firefox`, `safari`, `ios`, `edge`, `random` или пустого поля) всегда используется **последний отпечаток указанного браузера**, снятый напрямую с актуальной версии этого браузера. Работает и для REALITY, и для обычного TLS 1.3 (через встроенный сборщик ClientHello с автоматическим откатом на BoringSSL для серверов с TLS 1.2).

**Кастомные отпечатки (сделаны нами, используются по умолчанию):**

| `client-fingerprint` | Браузер | ML-KEM |
| --- | --- | --- |
| `chrome`, `android`, `xrust`, `""` | Chrome 156 | Да |
| `firefox` | Firefox 161 | Да |
| `safari`, `ios`, `hellosafari_26_3` | Safari 27.2 / iOS 18.7 | Да |
| `edge` | Chromium / Edge 156 | Да |
| `random`, `randomized`, `randomizednoalpn` | Случайный из 4 профилей выше | Да |

**Старые отпечатки из Xray (работают, только если указать их явно в панели):**

| `client-fingerprint` | Профиль | ML-KEM |
| --- | --- | --- |
| `xray_chrome`, `chrome133`, `hellochrome_133`, `chrome_133`, `chrome131`, `hellochrome_131`, `chrome155`, `hellochrome_155` | Chrome 133 | Да |
| `xray_firefox`, `firefox148`, `hellofirefox_148`, `firefox_148` | Firefox 148 | Да |
| `chrome120`, `hellochrome_120`, `chrome_120` | Chrome 120 | Нет |
| `firefox120`, `hellofirefox_120`, `firefox_120` | Firefox 120 | Нет |
| `safari16`, `hellosafari_16_0`, `safari_16_0`, `safari16_0`, `xray_safari` | Safari 16.0 | Нет |
| `ios14`, `helloios_14`, `ios_14`, `ios13`, `helloios_13`, `xray_ios` | iOS 14 | Нет |
| `edge85`, `helloedge_85`, `edge_85`, `edge106`, `helloedge_106`, `edge_106`, `xray_edge`, `360`, `360_11`, `hello360_11_0`, `xray_360`, `qq`, `qq11`, `helloqq_11_1`, `xray_qq` | Edge 85 / 106 / 360 / QQ | Нет |

### Транспорт и протоколы

- Добавлены режимы XHTTP `stream-up` и `packet-up`.
- [`finalmask`](website/guide/proxies.md#traffic-masks--finalmask) из Xray у прокси: TCP-маски (`fragment`, `sudoku`, `header-custom`, `noise` и др.), UDP/QUIC-маски (`mkcp-*`, `header-*`, `noise`, `salamander`/Gecko, `udphop`, …) и `quicParams`; конфиг проверяется при загрузке, ошибочная маска не молчит. Подробно: `website/guide/proxies.md`, раздел «Traffic masks — finalmask».
- WireGuard включён в сборку по умолчанию.
- Убраны VMess, Trojan и лишние протоколы; неподдерживаемые узлы в подписках пропускаются без падения парсера.

### Совместимость с mihomo

- Поддержка однодефисных флагов CLI (`-ext-ctl-unix` и т.д.) и локальных unix/pipe сокетов API.
- Поддержка ключей и поведения mihomo: `bbr-profile` у Hysteria2, теги `#DIRECT`/`#group` в DNS, `hosts` до матчинга правил, `include-all-proxies` с фильтрами, `sticky-sessions`, инлайн `proxy-provider`, `IN-TYPE` списком, `UID` диапазоном, ленивый health-check и быстрый старт API при недоступных провайдерах.

## Сборка

Нужны Rust, `cmake` и компилятор C++ (для BoringSSL):

```sh
cargo build --release -p meow-app
```

Готовый бинарник: `target/release/meow`.

## Запуск

```sh
./target/release/meow -d /path/to/config/dir -f config.yaml
```

## Лицензия

MIT (`LICENSE`), основано на [meow-rs](https://github.com/madeye/meow-rs).
