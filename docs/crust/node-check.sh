#!/bin/bash
# Проверка нод подписки через ядро: node-check.sh <бинарь> <конфиг.yaml> <mixed-port> <api-port> [go]
# Для каждой ноды из proxies: выходной IP через прокси. Секреты не печатаются.
BIN=$1; CFG=$2; MP=$3; AP=$4
$BIN ${5:+-d /tmp/crust-go-home} -f $CFG >/tmp/node-check.log 2>&1 & P=$!
sleep 3
ok=0; bad=0
for name in $(grep -E "^- name: " $CFG | awk '{print $3}'); do
  curl -s -X PUT -m 3 127.0.0.1:$AP/proxies/GLOBAL -d "{\"name\":\"$name\"}" >/dev/null
  r=$(curl -s -m 20 -x http://127.0.0.1:$MP https://api.ipify.org -w ' %{http_code} %{time_total}s' 2>&1 | tail -c 60)
  case "$r" in *" 200 "*) ok=$((ok+1)); echo "OK   $name $r";; *) bad=$((bad+1)); echo "FAIL $name $r";; esac
done
kill $P 2>/dev/null; wait $P 2>/dev/null
echo "итого: ok=$ok fail=$bad"
