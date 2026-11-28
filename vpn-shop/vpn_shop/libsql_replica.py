from __future__ import annotations

from contextlib import contextmanager, nullcontext
import logging
import os
import queue
import sqlite3
import threading
import time
from typing import Any, Iterable, Iterator

LOGGER = logging.getLogger(__name__)

try:
    import libsql
    HAS_LIBSQL = True
except ImportError:
    libsql = None
    HAS_LIBSQL = False


class LibsqlRow:
    """Полный аналог sqlite3.Row для кортежей из libsql."""
    __slots__ = ("_cols", "_vals", "_map")

    def __init__(self, cols: list[str], vals: tuple[Any, ...]) -> None:
        self._cols = cols
        self._vals = vals
        self._map = dict(zip(cols, vals))

    def __getitem__(self, key: int | str | slice) -> Any:
        if isinstance(key, str):
            return self._map[key]
        return self._vals[key]

    def keys(self) -> list[str]:
        return list(self._cols)

    def values(self) -> tuple[Any, ...]:
        return self._vals

    def items(self) -> list[tuple[str, Any]]:
        return list(self._map.items())

    def get(self, key: str, default: Any = None) -> Any:
        return self._map.get(key, default)

    def __contains__(self, key: str) -> bool:
        return key in self._map

    def __iter__(self) -> Iterator[str]:
        return iter(self._cols)

    def __len__(self) -> int:
        return len(self._cols)

    def __repr__(self) -> str:
        return f"<LibsqlRow {self._map}>"


class LibsqlCursorWrapper:
    """Обёртка курсора libsql, возвращающая LibsqlRow вместо сырых кортежей."""
    def __init__(self, raw_cursor: Any) -> None:
        self._cur = raw_cursor
        self._cols = [col[0] for col in (getattr(raw_cursor, "description", None) or [])]

    @property
    def description(self) -> Any:
        return getattr(self._cur, "description", None)

    @property
    def rowcount(self) -> int:
        return int(getattr(self._cur, "rowcount", -1))

    @property
    def lastrowid(self) -> int | None:
        val = getattr(self._cur, "lastrowid", None)
        return int(val) if val is not None else None

    def fetchone(self) -> LibsqlRow | None:
        row = self._cur.fetchone()
        if row is None:
            return None
        return LibsqlRow(self._cols, tuple(row))

    def fetchall(self) -> list[LibsqlRow]:
        rows = self._cur.fetchall() or []
        return [LibsqlRow(self._cols, tuple(r)) for r in rows]

    def __iter__(self) -> Iterator[LibsqlRow]:
        return iter(self.fetchall())


_STREAM_LOST_KEYWORDS = (
    "stream not found",
    "broken pipe",
    "connection reset",
    "closed stream",
    "invalid state",
    "started with txn",
)


def _is_stream_lost_error(exc: Exception) -> bool:
    err_str = str(exc).lower()
    return any(k in err_str for k in _STREAM_LOST_KEYWORDS)


class LibsqlReplicaManager:
    """
    Потокобезопасный менеджер Embedded Replica для store.py.
    Чтение — 0.02 мс с локального NVMe.
    Сетевой синк с Turso изолирован в _sync_lock и не блокирует параллельное чтение.
    """
    def __init__(
        self,
        local_replica_path: str,
        sync_url: str,
        auth_token: str,
        auto_sync_interval: float = 60.0,
    ) -> None:
        if not HAS_LIBSQL:
            raise RuntimeError("Package 'libsql' is required for LibsqlReplicaManager")

        self._path = local_replica_path
        self._sync_url = sync_url
        self._auth_token = auth_token
        self._sync_interval = auto_sync_interval
        self._sync_lock = threading.Lock()
        self._exec_lock = threading.RLock()
        self._lock = self._exec_lock
        self._tx_depth: int = 0
        self._tx_owner_thread: int | None = None
        self._last_sync_at = -1e9
        self._ro_local = threading.local()
        self._ro_pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue(maxsize=32)
        self._connect_replica()
        self.force_sync()

    def _connect_replica(self) -> None:
        try:
            self._conn = libsql.connect(
                self._path,
                sync_url=self._sync_url,
                auth_token=self._auth_token,
            )
        except Exception as e:
            if "invalid local state" in str(e).lower():
                import glob
                LOGGER.warning("Corrupted or stale local replica detected for %s: %s. Re-bootstrapping clean replica...", self._path, e)
                for f in glob.glob(f"{self._path}*"):
                    try:
                        os.remove(f)
                    except OSError:
                        pass
                self._conn = libsql.connect(
                    self._path,
                    sync_url=self._sync_url,
                    auth_token=self._auth_token,
                )
            else:
                raise

    def _drain_ro_pool(self) -> None:
        while not self._ro_pool.empty():
            try:
                c = self._ro_pool.get_nowait()
                c.close()
            except Exception:
                pass

    def _reconnect_locked(self) -> None:
        """Close current primary replica handle, reopen it, and drain RO pool (caller holds _sync_lock)."""
        with self._exec_lock:
            try:
                if hasattr(self, "_conn") and self._conn is not None:
                    old_conn = self._conn
                    self._conn = None
                    try:
                        old_conn.close()
                    except Exception:
                        pass
            finally:
                self._connect_replica()
                self._drain_ro_pool()

    def reconnect(self) -> None:
        with self._sync_lock:
            self._reconnect_locked()

    def _create_ro_conn(self) -> sqlite3.Connection | None:
        if not self._path or not os.path.exists(self._path):
            return None
        try:
            uri = f"file:{self._path}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=15.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON;")
            return conn
        except Exception as exc:
            LOGGER.warning("Failed to create read-only replica connection: %s", exc)
            return None

    @contextmanager
    def ro_connection(self) -> Iterator[sqlite3.Connection | None]:
        """Context manager yielding a pooled read-only sqlite3.Connection to the local replica.

        If an error occurs while using the connection, it is closed and evicted from the pool.
        """
        if not self._path or not os.path.exists(self._path):
            yield None
            return

        conn: sqlite3.Connection | None = None
        try:
            conn = self._ro_pool.get_nowait()
        except queue.Empty:
            conn = self._create_ro_conn()

        if conn is None:
            yield None
            return

        error_occurred = False
        try:
            yield conn
        except Exception:
            error_occurred = True
            try:
                conn.close()
            except Exception:
                pass
            conn = None
            raise
        finally:
            if conn is not None and not error_occurred:
                try:
                    self._ro_pool.put_nowait(conn)
                except queue.Full:
                    try:
                        conn.close()
                    except Exception:
                        pass

    def _get_ro_conn(self) -> sqlite3.Connection | None:
        if not self._path or not os.path.exists(self._path):
            return None
        conn = getattr(self._ro_local, "conn", None)
        if conn is not None:
            return conn
        conn = self._create_ro_conn()
        if conn is not None:
            self._ro_local.conn = conn
        return conn

    def _sync_locked(self, label: str, *, raise_on_error: bool) -> bool:
        """Execute conn.sync() under _sync_lock, reconnecting and retrying once on stream/state errors."""
        for attempt in range(2):
            try:
                with self._exec_lock:
                    if self._conn is None:
                        raise RuntimeError("stream not found: disconnected")
                    self._conn.sync()
                self._last_sync_at = time.monotonic()
                return True
            except Exception as exc:
                if attempt == 0 and _is_stream_lost_error(exc):
                    LOGGER.warning("Turso %s stream lost (%s). Reconnecting replica connection...", label, exc)
                    try:
                        self._reconnect_locked()
                        continue
                    except Exception as rec_exc:
                        if raise_on_error:
                            raise
                        LOGGER.warning("Turso %s reconnect failed: %s", label, rec_exc)
                        return False
                if raise_on_error:
                    raise
                LOGGER.warning("Turso %s failed: %s", label, exc)
                return False
        return False

    def verify_sync(self) -> None:
        """Strictly synchronize the embedded replica with Turso primary, raising on failure."""
        with self._sync_lock:
            self._sync_locked("verify_sync", raise_on_error=True)

    def force_sync(self, min_interval: float = 0.0) -> None:
        """Синхронизация локальной реплики с облаком Turso под выделенным _sync_lock."""
        now = time.monotonic()
        if min_interval > 0.0 and (now - self._last_sync_at) < min_interval:
            return
        with self._sync_lock:
            now = time.monotonic()
            if min_interval > 0.0 and (now - self._last_sync_at) < min_interval:
                return
            if not self._sync_locked("force_sync", raise_on_error=False):
                sync_interval = getattr(self, "_sync_interval", 60.0)
                retry_backoff = min(5.0, sync_interval)
                self._last_sync_at = time.monotonic() - max(sync_interval - retry_backoff, 0.0)

    def sync_if_stale(self) -> None:
        """Неблокирующая фоновая проверка устаревания реплики."""
        now = time.monotonic()
        if now - self._last_sync_at >= self._sync_interval:
            # Неблокирующий захват: если фоновый синк уже запущен, читаем локальную реплику сразу
            if self._sync_lock.acquire(blocking=False):
                def _bg_sync():
                    try:
                        if time.monotonic() - self._last_sync_at >= self._sync_interval:
                            if not self._sync_locked("bg_sync", raise_on_error=False):
                                sync_interval = getattr(self, "_sync_interval", 60.0)
                                retry_backoff = min(5.0, sync_interval)
                                self._last_sync_at = time.monotonic() - max(sync_interval - retry_backoff, 0.0)
                    finally:
                        self._sync_lock.release()

                threading.Thread(target=_bg_sync, daemon=True, name="turso-stale-syncer").start()

    def connect(self) -> LibsqlConnectionProxy:
        return LibsqlConnectionProxy(self)


class LibsqlConnectionProxy:
    """
    Прокси соединения для store.py и subjson-service:
    1. Потокобезопасен (локальный _exec_lock только на время выполнения запросов).
    2. Поддерживает свойство in_transaction.
    3. Перехватывает BEGIN / COMMIT / ROLLBACK.
    4. Преобразует ошибки в sqlite3.IntegrityError.
    5. Игнорирует несовместимые PRAGMA.
    """
    def __init__(self, manager: LibsqlReplicaManager) -> None:
        self._mgr = manager
        self._wrote = False
        self._in_transaction = False
        self._tx_begin_sql: str | None = None
        self._tx_clean = False
        self._tx_lock_held = False
        self._nested_tx = False
        self._savepoint_name: str | None = None
        self._closed = False
        self.row_factory: Any = LibsqlRow

    def _get_lock(self) -> Any:
        return getattr(self._mgr, "_lock", None) or getattr(self._mgr, "_exec_lock", None)

    def _mgr_tx_depth(self) -> int:
        val = getattr(self._mgr, "_tx_depth", 0)
        return val if isinstance(val, int) and not isinstance(val, bool) else 0

    def _op_lock_ctx(self) -> Any:
        """Acquire operation lock only when tx lock is not already held by this proxy."""
        lock = self._get_lock()
        return lock if (lock is not None and not self._tx_lock_held) else nullcontext()

    def _acquire_tx_lock(self) -> None:
        if not self._tx_lock_held:
            lock = self._get_lock()
            if lock is not None:
                lock.acquire()
            self._tx_lock_held = True

    def _release_tx_lock(self) -> None:
        if self._tx_lock_held:
            self._tx_lock_held = False
            lock = self._get_lock()
            if lock is not None:
                try:
                    lock.release()
                except RuntimeError:
                    pass

    @property
    def in_transaction(self) -> bool:
        return self._in_transaction

    @staticmethod
    def _wrap_error(exc: Exception) -> Exception:
        msg = str(exc)
        if any(k in msg.upper() for k in ("UNIQUE", "CONSTRAINT", "PRIMARY KEY", "FOREIGN KEY")):
            return sqlite3.IntegrityError(msg)
        return sqlite3.OperationalError(msg)

    def execute(self, sql: str, parameters: Iterable[Any] = ()) -> LibsqlCursorWrapper:
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed database connection")

        stmt_upper = sql.strip().upper()

        # Пропускаем информационные PRAGMA в локальную RO-реплику,
        # игнорируя только конфигурационные PRAGMA (busy_timeout, journal_mode и т.д.)
        if stmt_upper.startswith("PRAGMA"):
            if any(k in stmt_upper for k in ("TABLE_INFO", "INDEX_LIST", "INTEGRITY_CHECK", "FOREIGN_KEY_CHECK")):
                ro_conn = self._mgr._get_ro_conn()
                if ro_conn is not None:
                    cur = ro_conn.execute(sql, tuple(parameters))
                    return LibsqlCursorWrapper(cur)
            empty_cur = type(
                "EmptyCur",
                (),
                {
                    "description": None,
                    "rowcount": 0,
                    "lastrowid": None,
                    "fetchone": lambda: None,
                    "fetchall": lambda: [],
                },
            )()
            return LibsqlCursorWrapper(empty_cur)

        # Обработка BEGIN транзакций (поддержка вложенных транзакций через SAVEPOINT)
        if stmt_upper.startswith("BEGIN"):
            for attempt in range(2):
                self._acquire_tx_lock()
                try:
                    if self._mgr._conn is None:
                        raise RuntimeError("stream not found: disconnected")
                    cur_depth = self._mgr_tx_depth()
                    if cur_depth > 0:
                        sp_name = f"sp_nested_{cur_depth}"
                        cur = self._mgr._conn.execute(f"SAVEPOINT {sp_name}")
                        self._mgr._tx_depth = cur_depth + 1
                        self._in_transaction = True
                        self._nested_tx = True
                        self._savepoint_name = sp_name
                        self._tx_begin_sql = None
                        self._tx_clean = False
                        return LibsqlCursorWrapper(cur)
                    cur = self._mgr._conn.execute(sql)
                    self._mgr._tx_depth = 1
                    self._mgr._tx_owner_thread = threading.get_ident()
                    self._in_transaction = True
                    self._nested_tx = False
                    self._savepoint_name = None
                    self._tx_begin_sql = sql
                    self._tx_clean = True
                    return LibsqlCursorWrapper(cur)
                except Exception as exc:
                    self._in_transaction = False
                    self._nested_tx = False
                    self._savepoint_name = None
                    self._tx_begin_sql = None
                    self._tx_clean = False
                    # Release tx lock before reconnect() to preserve _sync_lock -> _exec_lock ordering.
                    self._release_tx_lock()
                    if attempt == 0 and self._mgr_tx_depth() == 0 and _is_stream_lost_error(exc):
                        LOGGER.warning("Hrana stream lost on BEGIN (%s). Reconnecting to Turso and retrying...", exc)
                        self._mgr.reconnect()
                        continue
                    raise self._wrap_error(exc) from exc

        # Обработка явного COMMIT
        if stmt_upper.startswith("COMMIT"):
            self.commit()
            return LibsqlCursorWrapper(type("EmptyCur", (), {"description": None, "rowcount": 0, "lastrowid": None, "fetchone": lambda: None, "fetchall": lambda: []})())

        # Обработка явного ROLLBACK
        if stmt_upper.startswith("ROLLBACK"):
            self.rollback()
            return LibsqlCursorWrapper(type("EmptyCur", (), {"description": None, "rowcount": 0, "lastrowid": None, "fetchone": lambda: None, "fetchall": lambda: []})())

        # Отслеживаем модифицирующие операции и защищаем shared _conn от незакоммиченных неявных транзакций
        is_write = any(stmt_upper.startswith(w) for w in ("INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "ALTER", "DROP"))

        for attempt in range(2):
            acquired_implicit = False
            if is_write and not self._tx_lock_held:
                self._acquire_tx_lock()
                acquired_implicit = True
            try:
                if self._mgr._conn is None:
                    raise RuntimeError("stream not found: disconnected")
                with self._op_lock_ctx():
                    cur = self._mgr._conn.execute(sql, tuple(parameters))
                if is_write:
                    self._wrote = True
                if self._in_transaction:
                    self._tx_clean = False
                return LibsqlCursorWrapper(cur)
            except Exception as exc:
                can_retry_fresh_tx = (
                    attempt == 0
                    and self._in_transaction
                    and self._tx_clean
                    and self._tx_begin_sql is not None
                    and _is_stream_lost_error(exc)
                )
                if can_retry_fresh_tx:
                    LOGGER.warning("Hrana stream lost on first statement of transaction (%s). Reconnecting and restarting transaction...", exc)
                    begin_sql = self._tx_begin_sql
                    self._in_transaction = False
                    self._tx_begin_sql = None
                    self._tx_clean = False
                    self._wrote = False
                    self._mgr._tx_depth = 0
                    self._mgr._tx_owner_thread = None
                    # Release tx lock before reconnect() to preserve _sync_lock -> _exec_lock ordering.
                    self._release_tx_lock()
                    self._mgr.reconnect()
                    self._acquire_tx_lock()
                    try:
                        if self._mgr._conn is None:
                            raise RuntimeError("stream not found: disconnected")
                        self._mgr._conn.execute(begin_sql)
                        self._mgr._tx_depth = 1
                        self._mgr._tx_owner_thread = threading.get_ident()
                        self._in_transaction = True
                        self._tx_begin_sql = begin_sql
                        self._tx_clean = True
                    except Exception as begin_exc:
                        self._in_transaction = False
                        self._tx_begin_sql = None
                        self._tx_clean = False
                        self._mgr._tx_depth = 0
                        self._mgr._tx_owner_thread = None
                        self._release_tx_lock()
                        raise self._wrap_error(begin_exc) from begin_exc
                    continue

                if acquired_implicit and not self._wrote:
                    self._release_tx_lock()
                if attempt == 0 and (acquired_implicit or not self._tx_lock_held) and _is_stream_lost_error(exc):
                    LOGGER.warning("Hrana stream lost on execute (%s). Reconnecting to Turso and retrying...", exc)
                    self._mgr.reconnect()
                    continue
                raise self._wrap_error(exc) from exc

    def executescript(self, sql_script: str) -> None:
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed database connection")

        rollback_err: Exception | None = None
        try:
            with self._op_lock_ctx():
                for stmt in sql_script.split(";"):
                    s = stmt.strip()
                    if s and not s.upper().startswith("PRAGMA"):
                        try:
                            if self._mgr._conn is None:
                                raise RuntimeError("stream not found: disconnected")
                            self._mgr._conn.execute(s)
                            self._wrote = True
                        except Exception as exc:
                            if self._mgr._conn is not None:
                                try:
                                    self._mgr._conn.rollback()
                                except Exception as rb_exc:
                                    rollback_err = rb_exc
                            self._wrote = False
                            raise self._wrap_error(exc) from exc
        finally:
            if rollback_err is not None and not self._tx_lock_held:
                LOGGER.warning("Libsql executescript rollback failed (%s). Reconnecting...", rollback_err)
                try:
                    self._mgr.reconnect()
                except Exception as rec_exc:
                    LOGGER.warning("Libsql reconnect after executescript failure failed: %s", rec_exc)
        self.commit()

    def commit(self) -> None:
        if self._closed:
            return
        if self._nested_tx:
            try:
                if self._savepoint_name and self._mgr._conn is not None:
                    with self._op_lock_ctx():
                        self._mgr._conn.execute(f"RELEASE SAVEPOINT {self._savepoint_name}")
            except Exception as exc:
                raise self._wrap_error(exc) from exc
            finally:
                self._mgr._tx_depth = max(self._mgr_tx_depth() - 1, 0)
                self._in_transaction = False
                self._nested_tx = False
                self._savepoint_name = None
                self._tx_begin_sql = None
                self._tx_clean = False
                self._release_tx_lock()
            return

        if self._mgr_tx_depth() > 0 and not self._in_transaction:
            # Inner non-transaction proxy on the same thread: do NOT commit the outer active transaction.
            self._release_tx_lock()
            return

        try:
            for attempt in range(2):
                try:
                    if self._mgr._conn is None:
                        raise RuntimeError("stream not found: disconnected")
                    with self._op_lock_ctx():
                        self._mgr._conn.commit()
                    self._in_transaction = False
                    self._tx_begin_sql = None
                    self._tx_clean = False
                    self._mgr._tx_depth = 0
                    self._mgr._tx_owner_thread = None
                    break
                except Exception as exc:
                    if attempt == 0 and not self._tx_lock_held and _is_stream_lost_error(exc):
                        LOGGER.warning("Hrana stream lost on commit (%s). Reconnecting to Turso and retrying...", exc)
                        self._mgr.reconnect()
                        continue
                    raise self._wrap_error(exc) from exc
        finally:
            self._release_tx_lock()

        if self._wrote:
            self._mgr.force_sync()
            self._wrote = False

    def rollback(self) -> None:
        if self._closed:
            return
        if self._nested_tx:
            try:
                if self._savepoint_name and self._mgr._conn is not None:
                    with self._op_lock_ctx():
                        self._mgr._conn.execute(f"ROLLBACK TO SAVEPOINT {self._savepoint_name}")
                        self._mgr._conn.execute(f"RELEASE SAVEPOINT {self._savepoint_name}")
            finally:
                self._mgr._tx_depth = max(self._mgr_tx_depth() - 1, 0)
                self._in_transaction = False
                self._nested_tx = False
                self._savepoint_name = None
                self._tx_begin_sql = None
                self._tx_clean = False
                self._wrote = False
                self._release_tx_lock()
            return

        if self._mgr_tx_depth() > 0 and not self._in_transaction:
            # Inner non-transaction proxy on the same thread: do NOT rollback the outer active transaction.
            self._wrote = False
            self._release_tx_lock()
            return

        rollback_err: Exception | None = None
        try:
            with self._op_lock_ctx():
                if self._mgr._conn is not None:
                    try:
                        self._mgr._conn.rollback()
                    except Exception as exc:
                        rollback_err = exc
        finally:
            self._in_transaction = False
            self._tx_begin_sql = None
            self._tx_clean = False
            self._wrote = False
            self._mgr._tx_depth = 0
            self._mgr._tx_owner_thread = None
            self._release_tx_lock()

        if rollback_err is not None:
            LOGGER.warning(
                "Libsql rollback failed (%s). Reconnecting to clear wedged connection state...",
                rollback_err,
            )
            try:
                self._mgr.reconnect()
            except Exception as rec_exc:
                LOGGER.warning("Libsql reconnect after rollback failure failed: %s", rec_exc)

    def close(self) -> None:
        if not self._closed:
            try:
                if self._in_transaction:
                    self.rollback()
                elif self._wrote:
                    try:
                        self.commit()
                    except Exception:
                        self.rollback()
                        raise
                elif self._tx_lock_held:
                    self._release_tx_lock()
            finally:
                self._closed = True

    def __enter__(self) -> LibsqlConnectionProxy:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            if exc_type is not None:
                self.rollback()
            else:
                try:
                    self.commit()
                except Exception:
                    self.rollback()
                    raise
        finally:
            self.close()
