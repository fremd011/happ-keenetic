# happ-keenetic v2.5

PassWall-lite для Keenetic OS. Go + Web UI + xray/sing-box.

## Что нового в v2.5 (A + B)

### A. Connliberty-ready + надёжность
- **Stream JSON parser** — корректно парсит составные JSON-объекты (connliberty / Happ формат)
- **Fallback cache** — если подписка недоступна, используется последний кэш серверов
- **HTTP headers** — `User-Agent: happ-keenetic/2.5` + поддержка кастомных headers для подписок
- **Xray burstObservatory** — авто-балансировка `leastLoad` между серверами подписки
- **Proxy health check** — failover теперь проверяет работу прокси через локальный SOCKS5 (`curl --socks5-hostname`)

### B. Split-DNS + UDP
- **DNS over tunnel** — DNS-запросы идут через туннель (8.8.8.8 / 1.1.1.1), российские зоны → direct
- **UDP REDIRECT** — DNS (порт 53) заворачивается через прокси в режиме REDIRECT
- **TProxy auto-detect** — при старте проверяется `xt_TPROXY`. Если есть — включается TProxy для UDP+TCP

### Дополнительно
- **Basic Auth** — защита Web UI логином/паролем
- **Direct domains** — пользовательский список доменов для прямого обхода
- **Mobile-first UI** — переписан `static.html`, адаптивный дизайн

## Обновление с v2.4

```bash
# 1. Остановить текущий процесс
killall -9 happ-keenetic

# 2. Сделать бэкап
mkdir -p /opt/etc/happ-keenetic/backup-v24
cp /opt/etc/happ-keenetic/*.go /opt/etc/happ-keenetic/backup-v24/ 2>/dev/null
cp /opt/etc/happ-keenetic/*.html /opt/etc/happ-keenetic/backup-v24/ 2>/dev/null

# 3. Залить новые файлы
cp /path/to/main.go /opt/etc/happ-keenetic/
cp /path/to/parser.go /opt/etc/happ-keenetic/
cp /path/to/converter.go /opt/etc/happ-keenetic/
cp /path/to/static.html /opt/etc/happ-keenetic/

# 4. Собрать
cd /opt/etc/happ-keenetic
/opt/bin/go build -o happ-keenetic main.go parser.go converter.go
chmod +x happ-keenetic

# 5. Запустить
./happ-keenetic &
```

## Настройка connliberty

1. Откройте Web UI (`http://IP_роутера:3333`)
2. Вкладка **Подписки** → добавьте URL вида:
   ```
   https://connliberty.com/connection/subs/XXXX?r=1
   ```
3. Нажмите **Синхронизировать**
4. Вкладка **Серверы** → выберите сервер и нажмите **on**
5. Вкладка **Настройки**:
   - Включите **DNS через туннель**
   - Включите **TProxy** (если поддерживается ядром)
   - Включите **Авто-переключение серверов**
   - Установите **логин/пароль** для защиты UI

## Архитектура

```
Web UI (:3333) → API → parser.go (stream JSON) → main.go
                                    ↓
                         converter.go (xray → sing-box)
                                    ↓
                    xray/sing-box config + burstObservatory
                                    ↓
                         iptables REDIRECT / TProxy
```

## Требования

- Keenetic OS + Entware
- `xray-core` или `sing-box` в `/opt/sbin/`
- `curl` для proxy health check (обычно есть в Entware)
- ~20 МБ RAM для happ-keenetic + xray

## Лицензия

MIT
