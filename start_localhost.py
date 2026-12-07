import threading
import webbrowser

from server import serve

PORT = 8000


def open_browser() -> None:
    webbrowser.open(f"http://127.0.0.1:{PORT}")


if __name__ == "__main__":
    threading.Timer(0.8, open_browser).start()
    serve(port=PORT)
