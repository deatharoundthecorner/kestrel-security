from __future__ import annotations

import os
import sys
from pathlib import Path

import uvicorn
from PySide6.QtCore import QThread, QUrl, Signal
from PySide6.QtWidgets import QApplication, QMainWindow, QMessageBox
from PySide6.QtWebEngineWidgets import QWebEngineView


class DashboardServer(QThread):
    ready = Signal(int)
    failed = Signal(str)

    def __init__(self):
        super().__init__()
        self.server = None
        self.port: int | None = None

    def run(self):
        import asyncio

        async def serve():
            config = uvicorn.Config(
                "kestrel.api:app", host="127.0.0.1", port=0,
                log_level="warning", access_log=False,
            )
            self.server = uvicorn.Server(config)
            task = asyncio.create_task(self.server.serve())
            try:
                while not self.server.started and not task.done():
                    await asyncio.sleep(0.025)
                if task.done():
                    await task
                sockets = self.server.servers[0].sockets
                self.port = int(sockets[0].getsockname()[1])
                self.ready.emit(self.port)
                await task
            finally:
                pass

        try:
            asyncio.run(serve())
        except Exception as exc:
            self.failed.emit(str(exc))

    def stop(self):
        if self.server:
            self.server.should_exit = True
        self.wait(15_000)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Kestrel Security Assessment")
        self.resize(1440, 900)
        self.setMinimumSize(900, 600)
        self.view = QWebEngineView(self)
        self.view.setHtml(
            "<html><body style='background:#0a0f1b;color:#e7eef9;font:16px sans-serif;"
            "display:grid;place-items:center;height:90vh'><div>Starting local Kestrel…</div>"
            "</body></html>"
        )
        self.setCentralWidget(self.view)
        self.server = DashboardServer()
        self.server.ready.connect(self._load_dashboard)
        self.server.failed.connect(self._show_server_error)
        self.server.start()

    def _load_dashboard(self, port: int):
        self.view.setUrl(QUrl(f"http://127.0.0.1:{port}/"))

    def _show_server_error(self, message: str):
        QMessageBox.critical(self, "Kestrel could not start", message)

    def closeEvent(self, event):
        self.server.stop()
        event.accept()


def _configure_user_data() -> None:
    appdata = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local")
    data_dir = appdata / "Kestrel"
    data_dir.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("KESTREL_DB_PATH", str(data_dir / "kestrel.db"))
    os.environ.setdefault("KESTREL_ARTIFACTS", str(data_dir / "artifacts"))
    user_env = Path(os.environ.get("APPDATA") or Path.home()) / "Kestrel" / ".env"
    if user_env.is_file():
        from dotenv import load_dotenv

        load_dotenv(user_env, override=False)


def main() -> int:
    _configure_user_data()
    application = QApplication(sys.argv)
    application.setApplicationName("Kestrel")
    application.setOrganizationName("Kestrel")
    window = MainWindow()
    window.show()
    return application.exec()


if __name__ == "__main__":
    raise SystemExit(main())
