# gunicorn >= 24 starts a control server thread that creates gunicorn.ctl in the working directory.
# Here the directory is read-only (ProtectSystem=strict): the thread logs an error while the worker
# forks, and the worker can inherit the held logging lock and hang forever (seen on gunicorn 25.1).
# Older gunicorn (Ubuntu 24.04 package) ignores unknown names in this file.
control_socket_disable = True

# One worker: the login rate limiter lives in process memory. Threads handle concurrency.
workers = 1
threads = 4
bind = "127.0.0.1:8081"
timeout = 30
graceful_timeout = 10
limit_request_line = 8190
forwarded_allow_ips = "127.0.0.1,::1"
