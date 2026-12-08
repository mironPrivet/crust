# TODO

## Crust (`mironPrivet/crust`) — исправление авто-таблицы nftables для `tproxy-port`

- **Проблема**: При запуске `crust` с `tproxy-port` (например, `7895` под OpenClash на OpenWrt) ядро автоматически создаёт собственную таблицу `nftables` (`inet meow_tproxy_<pid>_0`) с правилом:
  ```nft
  chain output {
      type nat hook output priority dstnat; policy accept;
      ip daddr 127.0.0.0/8 accept
      ...
      tcp dport 1-65535 redirect to :7895
  }
  ```
  В этом правиле нет исключения для локальных адресов роутера (`192.168.1.1` и др.), из-за чего запросы LuCI / OpenClash (`check_core_status`) к API `http://192.168.1.1:9090` перехватываются и падают по таймауту, а панель OpenClash в браузере бесконечно грузится.
- **Где чинить**: `crates/meow-listener/src/tproxy/firewall.rs` (и/или `crates/meow-config/src/lib.rs`, где `tproxy-port` включает авто-установку правил).
- **Что сделать**:
  1. Добавить `fib daddr type local accept` (и/или исключения для LAN/private подсетей) в `output`-цепочку, чтобы локальный трафик на интерфейсы роутера никогда не редиректился.
  2. Либо отключить автоматическую установку nftables-правил для shorthand `tproxy-port` (как в `mihomo`, где фаерволом управляет внешний менеджер вроде OpenClash), оставив авто-правила только по явному флагу.
  3. Пересобрать `crust` под `aarch64-unknown-linux-musl` с `--features alloc-mimalloc` (без `logbook`/`traffic-ledger`), задеплоить на роутер и убрать временный хук из `/etc/openclash/custom/openclash_custom_firewall_rules.sh`.

## Crust (`mironPrivet/crust`) — `include-all: true` + `filter` + `proxies: []` не матчит ноды

- **Проблема**: В конфиге OpenClash группы стран (`🇵🇱 Польша · ноды`, `🇵🇱 Польша · мост`, `🇫🇮 Финляндия · ноды`, `🇫🇮 Финляндия · мост`, `🇩🇪 Германия · ноды`, `🇩🇪 Германия · мост`, `✳️ Claude`) с параметрами `include-all: true`, `filter` (кириллица + `(?i)`) и `proxies: []` не матчат ни одной ноды (`matched no proxies; using COMPATIBLE (direct)`). В результате `⚡️ Автовыбор` и зависимые селекторы идут в `DIRECT`, и проксирование не работает.
- **Где чинить**: `crates/meow-config/src/proxy_parser.rs` (логика `include-all` + `filter`/`exclude-filter` при наличии пустого `proxies: []`, а также проверка regex-матчинга с кириллицей / `(?i)`).
- **Что сделать**:
  1. Воспроизвести на конфиге с `include-all: true`, `filter: "(?i)Польша.*XHTTP$"`, `exclude-filter: "(?i)(МОСТ|MOCT)"`, `proxies: []`.
  2. Исправить парсер прокси-групп для полного паритета с `mihomo` и добавить unit-тест.

## Crust (`mironPrivet/crust`) — `external-ui` + `external-ui-name` отдаёт 404 на `/ui/<name>/`

- **Проблема**: При `external-ui: "/usr/share/openclash/ui"` и `external-ui-name: metacubexd` OpenClash открывает панель по адресу `http://<router>:9090/ui/metacubexd/`, ожидая, что директория `external-ui` раздаётся на `/ui/`. В `crust` вместо этого `external-ui` и `external-ui-name` склеиваются и монтируются напрямую в `/ui/`, из-за чего `/ui/metacubexd/` возвращает `404 Not Found`.
- **Где чинить**: `crates/meow-api` / `crates/meow-app` (монтирование статики `external-ui`).
- **Что сделать**:
  1. Обеспечить совместимость с `mihomo` / OpenClash: раздавать каталог `external-ui` по `/ui/` (чтобы работали `/ui/metacubexd/`, `/ui/zashboard/` и т.д.), либо поддержать оба пути.
  2. Добавить тест на раздачу `external-ui` с подкаталогом `external-ui-name`.

