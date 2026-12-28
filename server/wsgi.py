"""WSGI entry point: gunicorn --config gunicorn.conf.py wsgi:app (run from the server/ directory)."""
from app import create_app

app = create_app()

if __name__ == "__main__":  # local development only
    import os

    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8081")), debug=False)
