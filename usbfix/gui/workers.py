"""Background workers so the GUI stays responsive during scans (with progress & cancel)."""
import threading

from PySide6.QtCore import QThread, Signal


class ScanWorker(QThread):
    """Quick or DEEP scan of one target."""
    finding = Signal(object)
    progress = Signal(int, int)   # done, total
    done = Signal(object)         # ScanResult on success, Exception on failure

    def __init__(self, scanner, target, deep=False, parent=None):
        super().__init__(parent)
        self.scanner = scanner
        self.target = target
        self.deep = deep
        self.cancel_event = threading.Event()

    def cancel(self):
        self.cancel_event.set()

    def run(self):
        try:
            result = self.scanner.scan(
                self.target,
                on_finding=self.finding.emit,
                deep=self.deep,
                on_progress=self.progress.emit,
                cancel_event=self.cancel_event,
            )
        except Exception as e:  # surface in the main thread
            result = e
        self.done.emit(result)


class ScanAllWorker(QThread):
    """SCAN FOR ALL — scans every mounted drive in sequence (supports quick & deep)."""
    drive_done = Signal(object, object)   # drive mountpoint, ScanResult or Exception
    progress = Signal(int, int)           # done, total (current drive)
    finished_all = Signal()               # emitted after the last drive

    def __init__(self, scanner, mounts, deep=False, parent=None):
        super().__init__(parent)
        self.scanner = scanner
        self.mounts = mounts
        self.deep = deep
        self.cancel_event = threading.Event()

    def cancel(self):
        self.cancel_event.set()

    def run(self):
        for mp in self.mounts:
            if self.cancel_event.is_set():
                break
            try:
                result = self.scanner.scan(
                    mp,
                    on_finding=None,
                    deep=self.deep,
                    on_progress=self.progress.emit,
                    cancel_event=self.cancel_event,
                )
            except Exception as e:
                result = e
            self.drive_done.emit(mp, result)
        self.finished_all.emit()


class CleanWorker(QThread):
    item = Signal(object)
    done = Signal(object)

    def __init__(self, cleaner, findings, parent=None):
        super().__init__(parent)
        self.cleaner = cleaner
        self.findings = findings
        self.cancel_event = threading.Event()

    def cancel(self):
        self.cancel_event.set()

    def run(self):
        self.done.emit(
            self.cleaner.apply(
                self.findings,
                confirm=None,
                on_result=self.item.emit,
                cancel_event=self.cancel_event,
            )
        )


class PersWorker(QThread):
    done = Signal(object)

    def __init__(self, removable_mounts, parent=None):
        super().__init__(parent)
        self.removable_mounts = removable_mounts

    def run(self):
        from ..persistence import scan_persistence
        try:
            self.done.emit(scan_persistence(removable_mounts=self.removable_mounts))
        except Exception as e:
            self.done.emit(e)
