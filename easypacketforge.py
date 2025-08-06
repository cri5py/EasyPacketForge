import sys
import difflib
import socket
from PyQt5.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QPushButton, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QTextEdit, QFileDialog, QMessageBox
)
from PyQt5.QtGui import QColor, QTextCharFormat
from scapy.all import rdpcap, wrpcap, Ether, IP, TCP, UDP, Raw


class PacketDiffEditor(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PCAP Packet Editor with Live Diff and History")
        self.setGeometry(200, 200, 1000, 750)

        self.original_packets = []
        self.modified_packets = []
        self.change_history = []

        # Layout
        layout = QVBoxLayout()

        # File buttons
        self.load_btn = QPushButton("Load PCAP")
        self.save_btn = QPushButton("Save Modified PCAP")
        self.apply_btn = QPushButton("Apply Changes")

        # Input fields
        self.old_ip = QLineEdit(); self.old_ip.setPlaceholderText("Old IP")
        self.new_ip = QLineEdit(); self.new_ip.setPlaceholderText("New IP")
        self.old_mac = QLineEdit(); self.old_mac.setPlaceholderText("Old MAC")
        self.new_mac = QLineEdit(); self.new_mac.setPlaceholderText("New MAC")
        self.old_port = QLineEdit(); self.old_port.setPlaceholderText("Old Port")
        self.new_port = QLineEdit(); self.new_port.setPlaceholderText("New Port")
        self.payload_search = QLineEdit(); self.payload_search.setPlaceholderText("Payload Search")
        self.payload_replace = QLineEdit(); self.payload_replace.setPlaceholderText("Payload Replace")

        # Widgets
        self.packet_list = QListWidget()
        self.diff_view = QTextEdit(); self.diff_view.setReadOnly(True)
        self.history_view = QTextEdit(); self.history_view.setReadOnly(True)

        # Add to layout
        layout.addWidget(self.load_btn)
        layout.addWidget(QLabel("Replace IP"))
        layout.addWidget(self.old_ip); layout.addWidget(self.new_ip)
        layout.addWidget(QLabel("Replace MAC"))
        layout.addWidget(self.old_mac); layout.addWidget(self.new_mac)
        layout.addWidget(QLabel("Replace Port"))
        layout.addWidget(self.old_port); layout.addWidget(self.new_port)
        layout.addWidget(QLabel("Payload Search/Replace"))
        layout.addWidget(self.payload_search); layout.addWidget(self.payload_replace)
        layout.addWidget(self.apply_btn)

        layout.addWidget(QLabel("Packets"))
        layout.addWidget(self.packet_list)

        layout.addWidget(QLabel("Live Diff (Original 🔴 vs Modified 🔵)"))
        layout.addWidget(self.diff_view)

        layout.addWidget(QLabel("Change History"))
        layout.addWidget(self.history_view)

        layout.addWidget(self.save_btn)
        self.setLayout(layout)

        # Connect signals
        self.load_btn.clicked.connect(self.load_pcap)
        self.save_btn.clicked.connect(self.save_pcap)
        self.apply_btn.clicked.connect(self.handle_apply)
        self.packet_list.itemClicked.connect(self.display_diff)

    def load_pcap(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open PCAP File", "", "PCAP Files (*.pcap)")
        if path:
            try:
                self.original_packets = rdpcap(path)
                self.modified_packets = [pkt.copy() for pkt in self.original_packets]
                self.packet_list.clear()
                for i, pkt in enumerate(self.original_packets):
                    self.packet_list.addItem(f"Packet {i + 1}")
                self.diff_view.clear()
                self.history_view.clear()
                self.change_history = []
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to read pcap: {e}")

    def save_pcap(self):
        if not self.modified_packets:
            QMessageBox.warning(self, "No Data", "No modified packets to save.")
            return

        path, _ = QFileDialog.getSaveFileName(self, "Save Modified PCAP", "", "PCAP Files (*.pcap)")
        if path:
            try:
                wrpcap(path, self.modified_packets)
                QMessageBox.information(self, "Saved", f"Saved modified packets to:\n{path}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to save pcap: {e}")

    def handle_apply(self):
        if not self.modified_packets:
            self.modified_packets = [pkt.copy() for pkt in self.original_packets]

        changes = []

        # Get values
        old_ip, new_ip = self.old_ip.text().strip(), self.new_ip.text().strip()
        old_mac, new_mac = self.old_mac.text().strip().lower(), self.new_mac.text().strip().lower()
        search_payload = self.payload_search.text().encode()
        replace_payload = self.payload_replace.text().encode()

        try:
            old_port = int(self.old_port.text())
            new_port = int(self.new_port.text())
        except ValueError:
            old_port = new_port = None

        for pkt in self.modified_packets:
            try:
                if Ether in pkt:
                    if old_mac and pkt[Ether].src.lower() == old_mac:
                        pkt[Ether].src = new_mac
                        changes.append(f"MAC src: {old_mac} → {new_mac}")
                    if old_mac and pkt[Ether].dst.lower() == old_mac:
                        pkt[Ether].dst = new_mac
                        changes.append(f"MAC dst: {old_mac} → {new_mac}")

                if IP in pkt:
                    if old_ip and pkt[IP].src == old_ip and self.valid_ip(new_ip):
                        pkt[IP].src = new_ip
                        changes.append(f"IP src: {old_ip} → {new_ip}")
                    if old_ip and pkt[IP].dst == old_ip and self.valid_ip(new_ip):
                        pkt[IP].dst = new_ip
                        changes.append(f"IP dst: {old_ip} → {new_ip}")

                if (TCP in pkt or UDP in pkt) and old_port is not None:
                    if pkt.sport == old_port:
                        pkt.sport = new_port
                        changes.append(f"Port src: {old_port} → {new_port}")
                    if pkt.dport == old_port:
                        pkt.dport = new_port
                        changes.append(f"Port dst: {old_port} → {new_port}")

                if Raw in pkt and search_payload in pkt[Raw].load:
                    pkt[Raw].load = pkt[Raw].load.replace(search_payload, replace_payload)
                    changes.append(f"Payload: {search_payload.decode(errors='ignore')} → {replace_payload.decode(errors='ignore')}")

                if IP in pkt: del pkt[IP].chksum
                if TCP in pkt: del pkt[TCP].chksum
                if UDP in pkt: del pkt[UDP].chksum

            except Exception as e:
                print(f"Packet error: {e}")

        if changes:
            summary = "\n".join(set(changes))
            self.change_history.append(summary)
            self.update_history_view()

        # Update diff preview
        self.update_diff()

    def update_diff(self):
        current = self.packet_list.currentRow()
        if current >= 0:
            self.display_diff(self.packet_list.item(current))

    def display_diff(self, item: QListWidgetItem):
        index = self.packet_list.row(item)
        if index >= len(self.original_packets): return

        original = str(self.original_packets[index].show(dump=True)).splitlines()
        modified = str(self.modified_packets[index].show(dump=True)).splitlines()
        diff = list(difflib.ndiff(original, modified))

        self.diff_view.clear()
        cursor = self.diff_view.textCursor()

        for line in diff:
            fmt = QTextCharFormat()
            if line.startswith("-"):
                fmt.setForeground(QColor("red"))
            elif line.startswith("+"):
                fmt.setForeground(QColor("blue"))
            else:
                fmt.setForeground(QColor("black"))
            cursor.insertText(line + "\n", fmt)

    def update_history_view(self):
        self.history_view.clear()
        self.history_view.append("\n--- Change History ---\n")
        for idx, change in enumerate(self.change_history, 1):
            self.history_view.append(f"[{idx}] {change}\n")

    def valid_ip(self, ip):
        try:
            socket.inet_aton(ip)
            return True
        except socket.error:
            return False


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = PacketDiffEditor()
    window.show()
    sys.exit(app.exec_())
