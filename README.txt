Notes & ToDo (Standalone) — v1.1.1
==================================

Автономное веб-приложение для текстовых заметок и двухколоночных списков ToDo («Сделать» ⇄
«Готово») с группами пунктов, общим доступом, личным справочником контактов и светлой/тёмной
темой.

Репозиторий: https://github.com/shinleinen-dotcom/notes-webapp (лицензия MIT, см. LICENSE).
Документация в комплекте доступна в трёх форматах: README.md, README.txt и README.html.

- Бэкенд: Python 3 + Flask + Gunicorn + SQLite (WAL с автоматическими миграциями).
- Фронтенд: чистое SPA (public/) на ES-модулях без этапа сборки.
- Поддерживаемые системы (install.sh): Ubuntu 24.04+ и Debian 13+ (systemd, python3 должен
  быть установлен до запуска). Используются только системные apt-пакеты python3-flask (с
  python3-werkzeug >= 2.3 для scrypt), gunicorn и python3-cryptography (опционально caddy и
  fail2ban). Установщик обновляет индекс apt update, проверяет кандидата python3-werkzeug >=
  2.3 и при несовместимости (например, Debian 12 с Werkzeug 2.2.2) останавливается до
  установки пакетов и изменения файлов.
- Управление пользователями: только администратором сервера через CLI sudo notes-admin.
  Самостоятельной регистрации нет; при первом входе требуется сменить временный пароль.

Возможности
-----------

- Текстовые заметки и списки ToDo с двумя колонками («Сделать» и «Готово»), переносом
  стрелками и переупорядочиванием пунктов внутри колонки.
- 16 встроенных групп пунктов ToDo с 3D-иконками (включая WebP-спрайт sprite.webp, группы
  «Гастрономия» и «Прочее»), пользовательские группы с автоматическим подбором уникальных
  цветов, фильтрация по группе и список 5 последних использованных групп.
- Опциональные количества в пунктах ToDo: диалог переноса с кнопками −/+, автоматический
  пересчёт остатка, возврат пункта при обнулении, суммирование дубликатов при добавлении и
  при массовых операциях.
- Закрепление заметок (личное для получателей), цветовые метки, курсорная пагинация и поиск
  без учёта регистра (включая кириллицу) по заголовку, тексту, пунктам, названиям групп и
  владельцу.
- Личный справочник контактов и совместный доступ к заметкам с правами read (только чтение)
  и write (чтение и изменение).
- Встроенный зашифрованный автобэкап в Cloudflare R2 / Backblaze B2 / S3 (AES-256-GCM +
  HKDF-SHA256, systemd-таймер notes-backup.timer, CLI notes-backup) плюс локальные backup.sh
  и restore.sh.
- Светлая и тёмная тема с защитой от принудительной инверсии цветов (Auto-Dark) в мобильных
  браузерах.

Быстрая установка (Ubuntu 24.04+ / Debian 13+, systemd)
-------------------------------------------------------

Клонируйте репозиторий (рекомендуется зафиксированный релизный тег v1.1.1, либо ветку main)
и запустите установку одной командой (без вопросов):

    git clone --branch v1.1.1 https://github.com/shinleinen-dotcom/notes-webapp.git
    cd notes-webapp

    # Вариант А: с доменом (авто-HTTPS Let's Encrypt, порт и ufw настроятся сами, создастся admin)
    sudo bash install.sh -y --domain notes.example.com

    # Вариант Б: вообще без параметров (сам определит IP или существующий Nginx/Caddy, создаст admin)
    sudo bash install.sh -y

(Если используется готовый релизный архив .tar.gz, распакуйте его командой tar -xzf
notes-webapp-standalone-1.1.1.tar.gz && cd notes-webapp-standalone-1.1.1 и выполните те же
команды sudo bash install.sh ....)

Или запустите интерактивно (sudo bash install.sh) — достаточно 3 раза нажать Enter (режим,
домен/IP, логин первого пользователя) либо ввести свои значения. Внутренний порт (8081 или
первый свободный), фаервол ufw (если включён) и временный пароль настраиваются
автоматически.

Поддерживаются 3 режима работы:

1. Автоматический HTTPS через Caddy (--mode caddy, включается автоматически при --domain /
   --ip)
   - Для домена (--domain notes.example.com): Caddy запускает выпуск и автопродление
     сертификата Let's Encrypt асинхронно после старта (проверить статус: journalctl -u
     caddy -n 50 --no-pager). По умолчанию используются TCP-порты 443 и 80 (HTTP-01 и
     редирект http:// → https://); с флагом --no-http отключаются и порт 80, и HTTP-01
     (остаётся только TCP 443 и TLS-ALPN-01).
   - Для IP-адреса (--ip 203.0.113.10): Caddy выпускает самоподписанный сертификат (tls
     internal) и слушает только TCP-порт 443 (порт 80 не открывается). Браузеры покажут
     предупреждение, пока сертификат не будет принят вручную или на устройства не будет
     установлен локальный корневой CA Caddy
     (/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt). Для доверенного
     HTTPS без настройки клиентов используйте домен.
   - Управляемый Caddy работает с admin off (локальный порт 2019 закрыт от приложений) и
     TCP-протоколами h1/h2 (без UDP/QUIC).
   - Фаервол ufw: если ufw уже включён (Status: active), установщик автоматически откроет
     только нужные порты (443/tcp, а для домена без --no-http ещё 80/tcp). Отключить это
     можно флагом --no-firewall. Неактивный ufw установщик никогда не включает.
   - Установщик не перезапишет чужой /etc/caddy/Caddyfile — при наличии своего Nginx/Caddy
     или занятого порта 443 в режиме -y автоматически выбирается proxy. Если на сервере за
     NAT нет публичного IP, -y без --domain/--ip безопасно выберет local.
2. За существующим прокси (--mode proxy)
   - Приложение слушает только 127.0.0.1:<PORT> с TRUST_PROXY=1 и COOKIE_SECURE=1 (для
     HTTPS-прокси; для HTTP укажите --cookie-secure 0).
   - Порты 80 и 443 не затрагиваются.
   - Готовые конфиги с подставленным портом и подпутём создаются в
     /etc/notes-webapp/examples/ (caddy-domain.caddy, caddy-subpath.caddy,
     nginx-domain.conf, nginx-subpath.conf).
3. Только локальный HTTP (--mode local)
   - Приложение слушает только 127.0.0.1:<PORT> (COOKIE_SECURE=0, TRUST_PROXY=0).
   - Удобно для локального Linux или доступа с другого компьютера через SSH-туннель:
       ssh -L 8081:127.0.0.1:8081 user@server
     После этого откройте http://127.0.0.1:8081/ в браузере.

[Примеры неинтерактивной установки]

    # Авто-HTTPS по домену (всё автоматом, первый пользователь — admin)
    sudo bash install.sh -y --domain notes.example.com

    # Авто-HTTPS по домену только на порту 443 (без порта 80) с именем alice
    sudo bash install.sh -y --domain notes.example.com --no-http --admin-user alice

    # Авто-HTTPS по IP (только порт 443, self-signed tls internal) + fail2ban
    sudo bash install.sh -y --ip 203.0.113.10 --with-fail2ban --admin-user alice

    # За существующим Nginx/Caddy на подпути /notes/
    sudo bash install.sh -y --mode proxy --subpath /notes --admin-user alice

    # Локальный HTTP на порту 8090
    sudo bash install.sh -y --mode local --port 8090 --admin-user alice

[Основные флаги install.sh]

  Флаг                      Назначение
  ------------------------  ------------------------
  -y, --yes                 быстрая установка/обновление без единого вопроса (автовыбор
                            режима, IP, свободного порта, ufw и пользователя admin)
  --mode caddy|proxy|local  явно задать режим веб-сервера / HTTPS
  --upgrade                 обновить установленную версию с сохранением настроек и БД
  --domain DOMAIN           домен для Caddy auto-HTTPS (автоматически включает --mode caddy)
  --ip IP                   IPv4/IPv6 для Caddy HTTPS на порту 443 (автоматически включает
                            --mode caddy)
  --email EMAIL             опциональный контактный email учётной записи ACME (требует
                            --domain)
  --no-http                 отключить порт 80 и ACME HTTP-01 в Caddy (только HTTPS на 443 /
                            TLS-ALPN-01; для --ip включается автоматически)
  --open-firewall           открыть нужные порты Caddy в активном ufw (включено по умолчанию
                            в режиме caddy)
  --no-firewall             не изменять правила ufw (при необходимости вывести команды
                            вручную)
  --subpath /PATH           публикация по подпути (например /notes; / или пусто — корень
                            сайта)
  --port PORT               порт Gunicorn на 127.0.0.1 (1024–65535; по умолчанию автовыбор с
                            8081)
  --cookie-secure 0|1       переопределить COOKIE_SECURE (по умолчанию 1 для caddy/proxy, 0
                            для local)
  --with-fail2ban           установить и настроить fail2ban (игнорируется в режиме local;
                            эффективно при прокси на том же узле)
  --admin-user USERNAME     логин первого пользователя при пустой БД (в режиме -y по
                            умолчанию admin)
  --admin-password-stdin    прочитать пароль первого пользователя из stdin (требует
                            --admin-user)
  --skip-user               не создавать первого пользователя при установке
  --non-interactive         не задавать интерактивные вопросы (вернуть ошибку при нехватке
                            флагов; без -y и --admin-user первый пользователь не создаётся)

Полная справка: bash install.sh --help.

Управление пользователями (notes-admin)
---------------------------------------

    sudo notes-admin list
    sudo notes-admin create-user alice --gen-password      # сгенерирует временный пароль
    sudo notes-admin create-user bob                       # спросит пароль скрыто (getpass)
    sudo notes-admin reset-password alice --gen-password   # сбросит пароль и отзовёт все сессии
    sudo notes-admin delete-user bob                       # удалит пользователя и все его заметки

Также поддерживаются флаги --password-stdin (для create-user / reset-password) и --yes (для
delete-user).

  [!] При первом входе по временному паролю все операции с заметками и контактами
      заблокированы до смены пароля.

Обновление без потери данных
----------------------------

Перейдите в каталог репозитория, получите свежие изменения и запустите обновление:

    cd notes-webapp
    # Если отслеживаете ветку main:
    git pull --ff-only
    # Или переключитесь на нужный релизный тег:
    # git fetch --tags && git checkout v1.1.1

    sudo bash install.sh --upgrade

(Если установка велась из .tar.gz-архива, распакуйте новый архив и запустите sudo bash
install.sh --upgrade из распакованного каталога. Можно также запустить sudo bash install.sh
— существующая установка определяется автоматически.)

При обновлении автоматически:

- проверяется совместимость зависимостей (apt update + кандидат python3-werkzeug >= 2.3) до
  изменения рабочих файлов;
- сервис кратковременно останавливается с подтверждением ActiveState и создаётся
  консистентная резервная копия БД в
  /var/backups/notes-webapp/notes-pre-upgrade-<дата>-<pid>.db с проверкой PRAGMA
  integrity_check;
- сохраняются /etc/notes-webapp/notes.env, /etc/notes-webapp/backup.env, БД (NOTES_DB /
  DB_PATH), пользователи и текущий /etc/caddy/Caddyfile; при старте новой версии схема
  SQLite мигрируется автоматически без потери данных;
- при ошибке запуска сервиса, Caddy или fail2ban выполняется автоматический откат кода,
  конфигов, правил ufw и самой БД из пред-обновленческого снимка.

  [!] Усиление Caddy при обновлении со старых версий: --upgrade намеренно не перезаписывает
      существующий /etc/caddy/Caddyfile. Если ваша установка создавалась до введения admin
      off и protocols h1 h2, install.sh --upgrade выведет предупреждение WARNING; чтобы
      применить обновлённый управляемый Caddyfile, переустановите конфигурацию Caddy с тем
      же доменом или IP:  sudo bash install.sh --domain notes.example.com (или sudo bash
      install.sh --ip 203.0.113.10).

Резервное копирование и восстановление
--------------------------------------

Создать бэкап (через встроенный SQLite Backup API Python, без пакета sqlite3):

    sudo bash backup.sh
    # или в конкретный файл:
    sudo bash backup.sh /root/notes-backup.db

Безопасное восстановление из резервной копии (проверяет PRAGMA integrity_check,
останавливает сервис, сохраняет копию текущей БД, очищает WAL/SHM, атомарно заменяет базу и
отзывает старые сессии):

    sudo bash restore.sh /root/notes-backup.db
    # сохранить старые сессии (не рекомендуется):
    sudo bash restore.sh --keep-sessions /root/notes-backup.db

[Зашифрованный облачный автобэкап в Cloudflare R2 / S3 (notes-backup)]

Установщик также ставит CLI /usr/local/sbin/notes-backup, юнит notes-backup.service,
календарный таймер notes-backup.timer (OnCalendar=*:0/15, RandomizedDelaySec=2min,
Persistent=true — догоняет пропущенные запуски после простоя) и шаблон
/etc/notes-webapp/backup.env (0600 root:root, недоступен веб-процессу notesapp).

Как это работает:

- Онлайн-снапшот notes.db (и аварийная сырая копия с sidecar-файлами -wal/-shm/-journal)
  потоково передаётся по stdout из изолированного процесса notesapp (с предварительной
  проверкой размера по страницам SQLite, без операций root в каталоге БД).
- Снапшот проверяется через PRAGMA integrity_check, foreign_key_check, совместимость колонок
  схемы (включая пробную миграцию старых версий схемы на копии) и лимиты выгрузки (64 МиБ БД
  / 72 МиБ шифротекст под MemoryMax=384M); пропуск загрузки при неизменном SHA-256 БД и
  key_fingerprint выполняется только после HEAD-подтверждения, что последний объект в S3/R2
  всё ещё существует.
- БД потоково сжимается (gzip, mtime=0) и шифруется на клиенте (HKDF-SHA256 + AES-256-GCM,
  уникальная соль и nonce на каждый снапшот); облако видит только шифротекст, а при restore
  скачивание и расшифровка выполняются потоково с проверкой суффикса SHA-256 шифротекста в
  имени объекта.
- Ротация по умолчанию хранит последние 48 снапшотов + по 1 снапшоту за каждый из последних
  30 календарных дней UTC (очистка запускается при загрузке, раз в 24 часа и при повторе
  после сбоя даже на unchanged-запусках). Все операции сериализуются через общую блокировку
  /run/notes-webapp/ops.lock до чтения backup.env.

    sudo notes-backup init-key                 # сгенерирует 256-битный ключ (сохраните в менеджер паролей!)
    sudo nano /etc/notes-webapp/backup.env     # впишите BACKUP_S3_ENDPOINT, BACKUP_S3_BUCKET, ключи и BACKUP_ENABLED=1
    sudo notes-backup test                     # проверит снапшот, шифрование и S3/R2
    sudo notes-backup run --force              # выполнит первый бэкап сразу
    sudo systemctl enable --now notes-backup.timer

Проверка, список и восстановление из облака (или перенос на новый VPS):

    sudo notes-backup status
    sudo notes-backup list
    # Экспорт в отдельный файл (не перезаписывает существующий файл без --force, запрещает путь живой БД и её sidecar-файлы):
    sudo notes-backup restore --latest --to /tmp/check-notes.db && sudo rm -f /tmp/check-notes.db
    # Восстановление живой БД (по умолчанию отзывает старые сессии; для их сохранения добавьте --keep-sessions):
    sudo notes-backup restore --latest --yes

- При восстановлении живой БД (restore --latest --yes) при сбое до замены файлов сервис
  перезапускается без изменения БД, а после замены выполняется откат только проверенного
  снапшота (сырой аварийный дамп с -wal/-shm/-journal сохраняется отдельно в .raw/ для
  ручного восстановления).
- Экспорт (--to <file>) и офлайн-расшифровка (decrypt) защищают путь живой БД (включая
  переопределения systemd) и при --force отказывают в перезаписи, если путь живой БД нельзя
  надёжно определить.

  [!] Ротация ключей и изоляция установок: для независимых серверов используйте отдельные
      bucket или разные BACKUP_S3_PREFIX. При смене ключа командой sudo notes-backup
      init-key --rotate сохраняйте предыдущий ключ в менеджере паролей (он нужен для
      расшифровки более старых снапшотов); следующий запуск notes-backup run автоматически
      загрузит свежий снимок под новым ключом.

Офлайн-расшифровка скачанного .db.gz.nwbk без S3:

    python3 server/backup.py decrypt notes-YYYYMMDDTHHMMSSZ-xxxxxxxxxxxx.db.gz.nwbk restored.db

Удаление
--------

    # Удалить сервис и код, сохранив БД, бэкапы и notes.env (по умолчанию)
    sudo bash uninstall.sh

    # Также вернуть прежний Caddyfile (если его создавал install.sh)
    sudo bash uninstall.sh --restore-caddy

    # Полное удаление вместе с БД, бэкапами, конфигом и пользователем notesapp
    sudo bash uninstall.sh --purge-data --restore-caddy

- Системные пакеты (python3-flask, gunicorn, python3-cryptography, caddy, fail2ban) при
  удалении не трогаются.

Пути и настройки
----------------

  Путь                                  Назначение
  ------------------------------------  ------------------------
  /opt/notes-webapp/server, /opt/notes-webapp/public
      код приложения (только чтение для сервиса)
  /etc/notes-webapp/notes.env           переменные окружения (0640 root:notesapp)
  /etc/notes-webapp/backup.env          настройки зашифрованного S3/R2 бэкапа (0600
                                        root:root)
  /etc/notes-webapp/examples/           готовые примеры конфигов Caddy и Nginx
  /var/lib/notes-webapp/notes.db        база SQLite (WAL)
  /var/backups/notes-webapp/            автоматические и ручные локальные бэкапы (0600
                                        root:root)
  /usr/local/sbin/notes-admin           CLI управления пользователями
  /usr/local/sbin/notes-backup          CLI зашифрованного S3/R2 бэкапа и восстановления
  /etc/systemd/system/notes-webapp.service
      systemd-юнит приложения с песочницей
  /etc/systemd/system/notes-backup.timer
      опциональный systemd-таймер автобэкапа (раз в 15 минут)

После правки /etc/notes-webapp/notes.env перезапустите сервис: sudo systemctl restart
notes-webapp.

Основные переменные окружения (notes.env)
-----------------------------------------

  Переменная        Описание
  ----------------  ------------------------
  NOTES_DB          путь к файлу SQLite (по умолчанию /var/lib/notes-webapp/notes.db)
  NOTES_PUBLIC_DIR  каталог статики (public/)
  COOKIE_SECURE     1 — cookie всегда __Host-notes_sid; Secure (для HTTPS, который
                    обеспечивает прокси; plain cookie отклоняется), 0 — для локального HTTP
  TRUST_PROXY       1 — доверять X-Forwarded-For/Proto/Prefix от локального reverse proxy.
                    Включать только когда Gunicorn слушает 127.0.0.1 за своим прокси на этом
                    же хосте
  NOTES_PORT        порт на 127.0.0.1 (используется при --upgrade)
  NOTES_MODE        caddy, proxy или local (используется при --upgrade)
  NOTES_SUBPATH     подпуть, например /notes, либо пусто для корня /

Безопасность
------------

- Пароли хранятся в виде scrypt-хэшей (werkzeug.security); для несуществующих логинов
  выполняется эквивалентная проверка DUMMY_HASH.
- Сессии: случайный токен (secrets.token_urlsafe(32)), в БД хранится только SHA-256, срок 30
  дней.
- session_gen: при смене/сбросе пароля все старые сессии мгновенно отзываются.
- CSRF-защита: все изменяющие запросы к /api/* требуют заголовок X-Requested-With:
  notes-webapp; CORS выключен.
- Ограничение частоты: 15 неудачных попыток входа / смены пароля за 15 минут с одного IPv4
  или подсети IPv6 /64, плюс 30 неудачных попыток за 15 минут на логин и 60 непустых
  поисковых запросов в минуту (429 RATE_LIMITED), а также ограничение параллельных
  scrypt-операций. В режимах caddy и proxy дополнительно подключается fail2ban (если
  установлен или указан --with-fail2ban).
- Жёсткая изоляция systemd: ProtectSystem=strict, ProtectHome=yes, PrivateUsers=yes,
  MemoryMax=200M, запрет привилегий и лишних syscalls.
- Проверка путей статики (realpath, защита от traversal, скрытых файлов, NT ADS и
  симлинков), заголовки CSP, X-Frame-Options: DENY, nosniff, Referrer-Policy: same-origin.

Диагностика и частые вопросы
----------------------------

- Проверить статус и логи сервиса:
      sudo systemctl status notes-webapp
      journalctl -u notes-webapp -n 100 --no-pager
- Проверить локальный ответ бэкенда (код 401 означает, что сервер запущен и работает
  корректно):
      curl -i http://127.0.0.1:8081/api/auth/me
- После входа сразу выбрасывает обратно на форму входа: проверьте, что при работе по
  обычному HTTP без TLS в /etc/notes-webapp/notes.env стоит COOKIE_SECURE=0 (браузер не
  отправляет Secure-cookie по HTTP). Для HTTPS должно быть COOKIE_SECURE=1.
- Caddy не выдаёт сертификат для домена: проверьте DNS A/AAAA запись домена, открытость
  портов 80/tcp и 443/tcp в фаерволе и логи journalctl -u caddy -n 100 --no-pager.
- На сервере уже работает свой Nginx или Caddy: используйте --mode proxy и подключите
  подходящий готовый пример из /etc/notes-webapp/examples/.

Локальный запуск для разработки / проверки
------------------------------------------

[Linux / macOS]

    python3 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt
    .venv/bin/python server/manage.py create-user alice --gen-password
    .venv/bin/python server/wsgi.py

[Windows (PowerShell)]

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe server\manage.py create-user alice --gen-password
    .\.venv\Scripts\python.exe server\wsgi.py

Откройте http://127.0.0.1:8081/. База создастся автоматически в data/notes.db.

Запуск автотестов:

    .venv/bin/python -m unittest discover -s tests -v
