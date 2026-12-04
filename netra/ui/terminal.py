import html
import re
from PySide6.QtWidgets import QWidget, QVBoxLayout, QLabel, QTextEdit, QHBoxLayout, QPushButton
from PySide6.QtGui import QTextCursor


ANSI = re.compile(r"\x1b\[([0-9;]*)m")
COLORS = {
    "error": "#ff6b78", "warning": "#f2bd5b", "success": "#66d9a3",
    "info": "#7db7ff", "muted": "#8492a6", "normal": "#d5deea",
}
ANSI_COLORS = {
    30: "#263445", 31: "#ff6b78", 32: "#66d9a3", 33: "#f2bd5b",
    34: "#7db7ff", 35: "#d49bff", 36: "#64d6d0", 37: "#d5deea",
    90: "#718096", 91: "#ff8791", 92: "#8ce7b8", 93: "#ffdb83",
    94: "#91c7ff", 95: "#e2b8ff", 96: "#8ce9e4", 97: "#ffffff",
}


class TerminalPane(QWidget):
    """Read-only process output. No shell prompt and no command input exist."""
    def __init__(self, title: str, hint: str, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 6, 8, 8)
        top = QHBoxLayout()
        self.title = QLabel(title)
        self.hint = QLabel(hint)
        self.hint.setObjectName("muted")
        self.clear_button = QPushButton("Очистить" if "Консоль" in title else "Clear")
        self.clear_button.setObjectName("subtle")
        self.clear_button.clicked.connect(self.clear)
        top.addWidget(self.title)
        top.addStretch()
        top.addWidget(self.hint)
        top.addWidget(self.clear_button)
        layout.addLayout(top)
        self.view = QTextEdit()
        self.view.setReadOnly(True)
        self.view.setAcceptRichText(True)
        self.view.setObjectName("terminal")
        self.view.document().setMaximumBlockCount(5000)
        layout.addWidget(self.view)

    def append(self, text: str, level: str = "normal"):
        text = str(text).replace("\x00", "")
        fallback = COLORS.get(level, COLORS["normal"])
        chunks = []
        cursor = 0
        current = fallback
        bold = False
        for match in ANSI.finditer(text):
            part = html.escape(text[cursor:match.start()]).replace("\n", "<br>")
            if part:
                weight = "700" if bold else "400"
                chunks.append(f'<span style="color:{current};font-weight:{weight}">{part}</span>')
            codes = [int(x) for x in match.group(1).split(";") if x] or [0]
            for code in codes:
                if code == 0:
                    current, bold = fallback, False
                elif code == 1:
                    bold = True
                elif code in ANSI_COLORS:
                    current = ANSI_COLORS[code]
            cursor = match.end()
        tail = html.escape(text[cursor:]).replace("\n", "<br>")
        if tail:
            weight = "700" if bold else "400"
            chunks.append(f'<span style="color:{current};font-weight:{weight}">{tail}</span>')
        self.view.moveCursor(QTextCursor.MoveOperation.End)
        self.view.insertHtml("".join(chunks) + "<br>")
        self.view.moveCursor(QTextCursor.MoveOperation.End)

    def clear(self):
        self.view.clear()
