import html
import re
from PySide6.QtWidgets import QWidget, QVBoxLayout, QLabel, QTextEdit, QHBoxLayout, QPushButton
from PySide6.QtGui import QTextCursor
from PySide6.QtCore import Qt


ANSI = re.compile(r"\x1b\[[0-9;]*m")
COLORS = {
    "error": "#ff6b78", "warning": "#f2bd5b", "success": "#66d9a3",
    "info": "#7db7ff", "muted": "#8492a6", "normal": "#d5deea",
}


class TerminalPane(QWidget):
    """A read-only process log. There is intentionally no command input."""
    def __init__(self, title: str, hint: str, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 6, 8, 8)
        top = QHBoxLayout()
        self.title = QLabel(title)
        self.hint = QLabel(hint)
        self.hint.setObjectName("muted")
        self.clear_button = QPushButton("Clear")
        self.clear_button.setObjectName("subtle")
        self.clear_button.clicked.connect(self.clear)
        top.addWidget(self.title)
        top.addStretch()
        top.addWidget(self.hint)
        top.addWidget(self.clear_button)
        layout.addLayout(top)
        self.view = QTextEdit()
        self.view.setReadOnly(True)
        self.view.setAcceptRichText(False)
        self.view.setObjectName("terminal")
        self.view.document().setMaximumBlockCount(5000)
        layout.addWidget(self.view)

    def append(self, text: str, level: str = "normal"):
        text = ANSI.sub("", str(text)).replace("\x00", "")
        color = COLORS.get(level, COLORS["normal"])
        safe = html.escape(text).replace("\n", "<br>")
        self.view.moveCursor(QTextCursor.MoveOperation.End)
        self.view.insertHtml(f'<span style="color:{color};white-space:pre-wrap">{safe}</span><br>')
        self.view.moveCursor(QTextCursor.MoveOperation.End)

    def clear(self):
        self.view.clear()
