"""
Production entry point. Run with a real WSGI server instead of Flask's development server:

    gunicorn --bind 127.0.0.1:5001 --workers 2 wsgi:app

(The development server and its debugger must never be used in production.)
"""
import logging

from app import create_app

logging.basicConfig(level=logging.INFO)
app = create_app()
