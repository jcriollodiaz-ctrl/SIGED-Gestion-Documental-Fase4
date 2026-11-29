from __future__ import annotations

import csv
import hashlib
import hmac
import html
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import uuid
import zipfile
import subprocess
import sys
import tkinter as tk

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional
from tkinter import filedialog, messagebox, simpledialog, ttk


# ==========================================================
# SIGED - SISTEMA DE GESTIÓN DOCUMENTAL EDUCATIVA
# Proyecto de grado - Ingeniería de Sistemas - UNAD
# Prototipo académico
# ==========================================================

ROOT = Path(__file__).resolve().parent

BG = "#eef3f9"
NAVY = "#15314f"
BLUE = "#1464a2"
GREEN = "#21856d"

ITERATIONS = 300_000

ROLES = ("administrador", "archivista", "consulta")

CATEGORIES = (
    "Académico",
    "Administrativo",
    "Laboral"
)

KINDS = ("Estudiante", "Personal")

ACCESS = ("General", "Reservado")

MAX_FILE = 10 * 1024 * 1024

ALLOWED_EXT = {
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg"
}


# ==========================================================
# FUNCIONES GENERALES Y SEGURIDAD
# ==========================================================

class AppError(Exception):
    pass


@dataclass(frozen=True)
class Session:
    user_id: int
    username: str
    role: str


def utc_now():
    return datetime.now().astimezone().isoformat(
        timespec="seconds"
    )


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS
    ).hex()


def password_valid(password):
    if (
        len(password) < 10
        or not re.search(r"[A-Za-zÁÉÍÓÚáéíóú]", password)
        or not re.search(r"\d", password)
    ):
        raise AppError(
            "La contraseña debe tener mínimo "
            "10 caracteres, letras y números."
        )


def clean(value, limit=150):
    return str(value or "").strip()[:limit]


def valid_file_header(path, ext):

    with path.open("rb") as fp:
        header = fp.read(16)

    if ext == ".pdf":
        return header.startswith(b"%PDF-")

    if ext == ".png":
        return header.startswith(b"\x89PNG\r\n\x1a\n")

    if ext in (".jpg", ".jpeg"):
        return header.startswith(b"\xff\xd8\xff")

    return False


def open_local(path):

    path = Path(path).resolve()

    if not path.is_file():
        raise AppError("El archivo no existe.")

    if sys.platform == "win32":
        os.startfile(str(path))

    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])

    else:
        subprocess.Popen(["xdg-open", str(path)])


# ==========================================================
# BASE DE DATOS SQLITE
# ==========================================================

class Repository:

    def __init__(self, root):

        self.root = Path(root).resolve()

        self.data = self.root / "datos_locales"

        self.files = self.data / "documentos"

        self.exports = self.root / "salidas"

        self.files.mkdir(
            parents=True,
            exist_ok=True
        )

        self.exports.mkdir(
            parents=True,
            exist_ok=True
        )

        self.db_path = self.data / "archivo.sqlite3"

        self.conn = sqlite3.connect(str(self.db_path))

        self.conn.row_factory = sqlite3.Row

        self.conn.execute("PRAGMA foreign_keys=ON")

        self.conn.execute("PRAGMA busy_timeout=3000")

        self._schema()

    def _schema(self):

        self.conn.executescript("""

        CREATE TABLE IF NOT EXISTS users(

            id INTEGER PRIMARY KEY,

            username TEXT NOT NULL UNIQUE,

            password_hash TEXT NOT NULL,

            salt TEXT NOT NULL,

            role TEXT NOT NULL CHECK(
                role IN (
                    'administrador',
                    'archivista',
                    'consulta'
                )
            ),

            active INTEGER NOT NULL DEFAULT 1,

            created_at TEXT NOT NULL

        );

        CREATE TABLE IF NOT EXISTS persons(

            id INTEGER PRIMARY KEY,

            kind TEXT NOT NULL CHECK(
                kind IN ('Estudiante','Personal')
            ),

            name TEXT NOT NULL,

            identifier TEXT,

            sede TEXT,

            grade TEXT,

            position TEXT,

            created_at TEXT NOT NULL

        );

        CREATE TABLE IF NOT EXISTS documents(

            id INTEGER PRIMARY KEY,

            category TEXT NOT NULL,

            title TEXT NOT NULL,

            doc_type TEXT NOT NULL,

            doc_year INTEGER NOT NULL,

            sede TEXT,

            description TEXT,

            person_id INTEGER REFERENCES persons(id),

            access_level TEXT NOT NULL CHECK(
                access_level IN ('General','Reservado')
            ),

            stored_name TEXT NOT NULL UNIQUE,

            original_name TEXT NOT NULL,

            file_sha256 TEXT NOT NULL,

            created_by INTEGER NOT NULL
                REFERENCES users(id),

            created_at TEXT NOT NULL

        );

        CREATE TABLE IF NOT EXISTS audit(

            id INTEGER PRIMARY KEY,

            user_id INTEGER REFERENCES users(id),

            action TEXT NOT NULL,

            target TEXT NOT NULL,

            detail TEXT,

            created_at TEXT NOT NULL

        );

        CREATE INDEX IF NOT EXISTS idx_documents_year
        ON documents(doc_year);

        CREATE INDEX IF NOT EXISTS idx_documents_type
        ON documents(doc_type);

        CREATE INDEX IF NOT EXISTS idx_documents_person
        ON documents(person_id);

        """)

        self.conn.commit()

    def close(self):
        self.conn.close()

    # ======================================================
    # ADMINISTRACIÓN DE USUARIOS
    # ======================================================

    def bootstrap_needed(self):

        return self.conn.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0] == 0

    def bootstrap(self, username, password):

        if not self.bootstrap_needed():

            raise AppError(
                "Ya existe un administrador inicial."
            )

        return self._insert_user(
            username,
            password,
            "administrador"
        )

    def _insert_user(self, username, password, role):

        username = clean(username, 35).lower()

        if not re.fullmatch(
            r"[a-z0-9_.-]{3,35}",
            username
        ):
            raise AppError(
                "El usuario debe contener entre "
                "3 y 35 caracteres válidos."
            )

        if role not in ROLES:
            raise AppError("Rol no válido.")

        password_valid(password)

        salt = secrets.token_bytes(16)

        try:

            with self.conn:

                cur = self.conn.execute("""

                    INSERT INTO users(
                        username,
                        password_hash,
                        salt,
                        role,
                        created_at
                    )

                    VALUES(?,?,?,?,?)

                """, (

                    username,
                    password_hash(password, salt),
                    salt.hex(),
                    role,
                    utc_now()

                ))

            return cur.lastrowid

        except sqlite3.IntegrityError as exc:

            raise AppError(
                "Ese usuario ya está registrado."
            ) from exc

    def login(self, username, password):

        row = self.conn.execute(

            """
            SELECT * FROM users
            WHERE username=? AND active=1
            """,

            (clean(username, 35).lower(),)

        ).fetchone()

        if not row or not hmac.compare_digest(

            password_hash(
                password,
                bytes.fromhex(row["salt"])
            ),

            row["password_hash"]

        ):

            raise AppError(
                "Usuario o contraseña incorrectos."
            )

        session = Session(
            row["id"],
            row["username"],
            row["role"]
        )

        self._audit(
            session,
            "LOGIN",
            "sesion"
        )

        return session

    def _require(self, session, roles=ROLES):

        if not isinstance(session, Session):

            raise AppError(
                "Debe iniciar sesión."
            )

        row = self.conn.execute(

            """
            SELECT username,role,active
            FROM users WHERE id=?
            """,

            (session.user_id,)

        ).fetchone()

        if (
            not row
            or not row["active"]
            or row["role"] != session.role
            or row["username"] != session.username
        ):

            raise AppError(
                "La sesión ya no es válida."
            )

        if session.role not in roles:

            raise AppError(
                "No tiene permisos para esta operación."
            )

    def _audit(
        self,
        session,
        action,
        target,
        detail=""
    ):

        with self.conn:

            self.conn.execute("""

                INSERT INTO audit(

                    user_id,
                    action,
                    target,
                    detail,
                    created_at

                )

                VALUES(?,?,?,?,?)

            """, (

                session.user_id,
                action,
                str(target),
                clean(detail, 250),
                utc_now()

            ))

    def create_user(
        self,
        session,
        username,
        password,
        role
    ):

        self._require(
            session,
            ("administrador",)
        )

        user_id = self._insert_user(
            username,
            password,
            role
        )

        self._audit(
            session,
            "CREAR_USUARIO",
            f"usuario:{user_id}",
            role
        )

        return user_id

    def list_users(self, session):

        self._require(
            session,
            ("administrador",)
        )

        return self.conn.execute("""

            SELECT id,username,role,active,created_at
            FROM users
            ORDER BY username

        """).fetchall()

    def change_password(self, session, old, new):

        self._require(session)

        row = self.conn.execute(

            """
            SELECT password_hash,salt
            FROM users WHERE id=?
            """,

            (session.user_id,)

        ).fetchone()

        if not hmac.compare_digest(

            row["password_hash"],

            password_hash(
                old,
                bytes.fromhex(row["salt"])
            )

        ):

            raise AppError(
                "La contraseña anterior es incorrecta."
            )

        password_valid(new)

        salt = secrets.token_bytes(16)

        with self.conn:

            self.conn.execute(

                """
                UPDATE users
                SET password_hash=?,salt=?
                WHERE id=?
                """,

                (
                    password_hash(new, salt),
                    salt.hex(),
                    session.user_id
                )

            )

        self._audit(
            session,
            "CAMBIO_CLAVE",
            f"usuario:{session.user_id}"
        )

    # ======================================================
    # REGISTRO DE ESTUDIANTES Y PERSONAL
    # ======================================================

    def create_person(

        self,
        session,
        kind,
        name,
        identifier="",
        sede="",
        grade="",
        position=""

    ):

        self._require(
            session,
            ("administrador", "archivista")
        )

        if kind not in KINDS or len(clean(name)) < 3:

            raise AppError(
                "Seleccione un tipo e ingrese "
                "un nombre válido."
            )

        with self.conn:

            cur = self.conn.execute("""

                INSERT INTO persons(

                    kind,
                    name,
                    identifier,
                    sede,
                    grade,
                    position,
                    created_at

                )

                VALUES(?,?,?,?,?,?,?)

            """, (

                kind,
                clean(name),
                clean(identifier, 40),
                clean(sede, 80),
                clean(grade, 40),
                clean(position, 100),
                utc_now()

            ))

        self._audit(
            session,
            "CREAR_PERSONA",
            f"persona:{cur.lastrowid}"
        )

        return cur.lastrowid

    def list_persons(self, session, query=""):

        self._require(session)

        q = f"%{clean(query, 80)}%"

        if session.role == "consulta":

            return self.conn.execute("""

                SELECT
                    id,
                    kind,
                    name,
                    '' AS identifier,
                    sede,
                    grade,
                    position

                FROM persons

                WHERE name LIKE ?

                ORDER BY name

            """, (q,)).fetchall()

        return self.conn.execute("""

            SELECT
                id,
                kind,
                name,
                identifier,
                sede,
                grade,
                position

            FROM persons

            WHERE name LIKE ?
            OR identifier LIKE ?

            ORDER BY name

        """, (q, q)).fetchall()

    # ======================================================
    # ALMACENAMIENTO DOCUMENTAL
    # ======================================================

    def add_document(

        self,
        session,
        source,
        category,
        title,
        doc_type,
        year,
        sede="",
        description="",
        person_id=None,
        access_level="Reservado"

    ):

        self._require(
            session,
            ("administrador", "archivista")
        )

        source = Path(source)

        if not source.is_file() or source.is_symlink():

            raise AppError(
                "Seleccione un archivo válido."
            )

        ext = source.suffix.lower()

        if (

            ext not in ALLOWED_EXT

            or source.stat().st_size > MAX_FILE

            or source.stat().st_size == 0

            or not valid_file_header(source, ext)

        ):

            raise AppError(
                "Solo se permiten PDF, PNG y JPG "
                "válidos de máximo 10 MB."
            )

        try:
            year = int(year)

        except (ValueError, TypeError):

            raise AppError(
                "El año debe ser numérico."
            )

        if year < 1950 or year > datetime.now().year + 1:

            raise AppError(
                "El año está fuera del rango permitido."
            )

        if (

            category not in CATEGORIES

            or access_level not in ACCESS

            or not clean(title)

            or not clean(doc_type)

        ):

            raise AppError(
                "Complete todos los campos obligatorios."
            )

        if person_id:

            person = self.conn.execute(

                "SELECT id FROM persons WHERE id=?",

                (person_id,)

            ).fetchone()

            if not person:

                raise AppError(
                    "La persona seleccionada no existe."
                )

        stored_name = f"{uuid.uuid4().hex}{ext}"

        dest = self.files / stored_name

        hash_obj = hashlib.sha256()

        try:

            with source.open("rb") as inp:

                with dest.open("xb") as out:

                    for chunk in iter(

                        lambda: inp.read(1024 * 1024),

                        b""

                    ):

                        out.write(chunk)

                        hash_obj.update(chunk)

            with self.conn:

                cur = self.conn.execute("""

                    INSERT INTO documents(

                        category,
                        title,
                        doc_type,
                        doc_year,
                        sede,
                        description,
                        person_id,
                        access_level,
                        stored_name,
                        original_name,
                        file_sha256,
                        created_by,
                        created_at

                    )

                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)

                """, (

                    category,
                    clean(title),
                    clean(doc_type),
                    year,
                    clean(sede, 80),
                    clean(description, 1000),
                    person_id,
                    access_level,
                    stored_name,
                    clean(source.name, 230),
                    hash_obj.hexdigest(),
                    session.user_id,
                    utc_now()

                ))

        except Exception:

            dest.unlink(missing_ok=True)

            raise

        self._audit(

            session,

            "AGREGAR_DOCUMENTO",

            f"documento:{cur.lastrowid}"

        )

        return cur.lastrowid

    # ======================================================
    # BÚSQUEDA DOCUMENTAL
    # ======================================================

    def search_documents(

        self,
        session,
        keyword="",
        category="",
        year="",
        doc_type="",
        sede=""

    ):

        self._require(session)

        sql = """

            SELECT

                d.id,
                d.title,
                d.category,
                d.doc_type,
                d.doc_year,
                d.sede,
                d.access_level,
                d.original_name,
                d.created_at,
                p.name AS person_name,
                p.kind AS person_kind,

                CASE
                    WHEN ?='consulta' THEN ''
                    ELSE COALESCE(p.identifier,'')
                END AS identifier

            FROM documents d

            LEFT JOIN persons p
            ON p.id=d.person_id

            WHERE 1=1

        """

        args = [session.role]

        if session.role == "consulta":

            sql += " AND d.access_level='General'"

        if keyword.strip():

            sql += """

                AND (

                    d.title LIKE ?

                    OR d.description LIKE ?

                    OR d.doc_type LIKE ?

                    OR p.name LIKE ?

            """

            args += [f"%{clean(keyword, 100)}%"] * 4

            if session.role != "consulta":

                sql += " OR p.identifier LIKE ?"

                args.append(
                    f"%{clean(keyword, 100)}%"
                )

            sql += ")"

        if category in CATEGORIES:

            sql += " AND d.category=?"

            args.append(category)

        if year.strip():

            try:

                args.append(int(year))

                sql += " AND d.doc_year=?"

            except ValueError:

                raise AppError(
                    "Año de filtro no válido."
                )

        if doc_type.strip():

            sql += " AND d.doc_type LIKE ?"

            args.append(
                f"%{clean(doc_type, 80)}%"
            )

        if sede.strip():

            sql += " AND d.sede LIKE ?"

            args.append(
                f"%{clean(sede, 80)}%"
            )

        sql += " ORDER BY d.id DESC LIMIT 500"

        return self.conn.execute(
            sql,
            args
        ).fetchall()

    def open_document(self, session, doc_id):

        self._require(session)

        row = self.conn.execute(

            "SELECT * FROM documents WHERE id=?",

            (doc_id,)

        ).fetchone()

        if not row or (

            session.role == "consulta"

            and row["access_level"] != "General"

        ):

            raise AppError(
                "No existe el documento o no "
                "tiene permiso para abrirlo."
            )

        path = self.files / row["stored_name"]

        if (

            not path.is_file()

            or path.is_symlink()

            or path.parent != self.files

        ):

            raise AppError(
                "El archivo físico no está disponible."
            )

        digest = hashlib.sha256(
            path.read_bytes()
        ).hexdigest()

        if not hmac.compare_digest(

            digest,

            row["file_sha256"]

        ):

            raise AppError(
                "El archivo fue modificado. "
                "Comprobación de integridad fallida."
            )

        self._audit(

            session,

            "CONSULTAR_DOCUMENTO",

            f"documento:{doc_id}"

        )

        return path

    # ======================================================
    # HISTORIAL ACADÉMICO Y LABORAL
    # ======================================================

    def documents_for_person(self, session, person_id):

        self._require(session)

        if session.role == "consulta":

            return self.conn.execute("""

                SELECT id,title,doc_year,doc_type

                FROM documents

                WHERE person_id=?

                AND access_level='General'

                ORDER BY doc_year DESC

            """, (person_id,)).fetchall()

        return self.conn.execute("""

            SELECT id,title,doc_year,doc_type

            FROM documents

            WHERE person_id=?

            ORDER BY doc_year DESC

        """, (person_id,)).fetchall()

    # ======================================================
    # REPORTES ESTADÍSTICOS
    # ======================================================

    def report(self, session):

        self._require(
            session,
            ("administrador", "archivista")
        )

        total = self.conn.execute(

            "SELECT COUNT(*) FROM documents"

        ).fetchone()[0]

        categories = self.conn.execute("""

            SELECT category,COUNT(*) AS cantidad

            FROM documents

            GROUP BY category

            ORDER BY category

        """).fetchall()

        types = self.conn.execute("""

            SELECT doc_type,COUNT(*) AS cantidad

            FROM documents

            GROUP BY doc_type

            ORDER BY cantidad DESC

        """).fetchall()

        years = self.conn.execute("""

            SELECT doc_year,COUNT(*) AS cantidad

            FROM documents

            GROUP BY doc_year

            ORDER BY doc_year DESC

        """).fetchall()

        persons = self.conn.execute("""

            SELECT kind,COUNT(*) AS cantidad

            FROM persons

            GROUP BY kind

        """).fetchall()

        return {

            "total": total,

            "categories": categories,

            "types": types,

            "years": years,

            "persons": persons

        }

    def export_report_csv(self, session, path):

        report = self.report(session)

        with Path(path).open(

            "w",

            newline="",

            encoding="utf-8-sig"

        ) as fp:

            writer = csv.writer(
                fp,
                delimiter=";"
            )

            writer.writerow([

                "REPORTE DOCUMENTAL SIGED",

                utc_now()

            ])

            writer.writerow([

                "Total documentos",

                report["total"]

            ])

            for name, key in [

                ("CATEGORÍAS", "categories"),

                ("TIPOS", "types"),

                ("AÑOS", "years"),

                ("PERSONAS", "persons")

            ]:

                writer.writerow([])

                writer.writerow([
                    name,
                    "Cantidad"
                ])

                for row in report[key]:

                    writer.writerow(tuple(row))

        self._audit(

            session,

            "EXPORTAR_REPORTE",

            "reporte_csv"

        )

    # ======================================================
    # GENERACIÓN DE CONSTANCIAS
    # ======================================================

    def create_certificate(
        self,
        session,
        person_id,
        text=""
    ):

        self._require(

            session,

            ("administrador", "archivista")

        )

        row = self.conn.execute(

            "SELECT * FROM persons WHERE id=?",

            (person_id,)

        ).fetchone()

        if not row:

            raise AppError(
                "Seleccione una persona existente."
            )

        def escaped(value):

            return html.escape(
                str(value or ""),
                quote=True
            )

        if row["kind"] == "Estudiante":

            doc_kind = "CONSTANCIA ACADÉMICA"

        else:

            doc_kind = "CONSTANCIA DE VINCULACIÓN"

        body = (

            f"Figura en el registro de prueba "

            f"como {escaped(row['kind'].lower())}, "

            f"con el nombre "

            f"<strong>{escaped(row['name'])}</strong>, "

            f"sede {escaped(row['sede'] or 'Sin indicar')}."

        )

        if row["kind"] == "Estudiante":

            body += (

                f" Grado registrado: "

                f"{escaped(row['grade'] or 'Sin indicar')}."

            )

        else:

            body += (

                f" Cargo registrado: "

                f"{escaped(row['position'] or 'Sin indicar')}."

            )

        extra = escaped(text[:500])

        html_doc = f"""

        <!DOCTYPE html>

        <html lang="es">

        <head>

            <meta charset="utf-8">

            <title>Constancia SIGED</title>

            <style>

                body {{

                    font-family: Arial, sans-serif;

                    max-width: 750px;

                    margin: 65px auto;

                    line-height: 1.8;

                    color: #15314f;

                }}

                h1 {{

                    text-align: center;

                    font-size: 24px;

                }}

                .notice {{

                    border: 2px solid #b45309;

                    padding: 18px;

                    text-align: center;

                    color: #b45309;

                    font-weight: bold;

                }}

                footer {{

                    margin-top: 90px;

                    border-top: 1px solid #999;

                    font-size: 12px;

                }}

            </style>

        </head>

        <body>

            <div class="notice">

                DOCUMENTO DE PRUEBA -

                BORRADOR SIN VALIDEZ OFICIAL

            </div>

            <h1>SIGED</h1>

            <h1>{doc_kind}</h1>

            <p>

                Se deja constancia para fines

                de demostración informática:

            </p>

            <p>{body}</p>

            <p>{extra}</p>

            <p>Fecha: {escaped(utc_now())}</p>

            <footer>

                Sistema de Gestión Documental Educativa.

                Prototipo académico.

                Requiere validación, autorización

                y firma institucional.

            </footer>

        </body>

        </html>

        """

        path = self.exports / (

            f"borrador_constancia_{person_id}_"

            f"{uuid.uuid4().hex[:8]}.html"

        )

        path.write_text(
            html_doc,
            encoding="utf-8"
        )

        self._audit(

            session,

            "GENERAR_BORRADOR",

            f"persona:{person_id}"

        )

        return path

    # ======================================================
    # AUDITORÍA
    # ======================================================

    def audit_log(self, session, limit=100):

        self._require(

            session,

            ("administrador",)

        )

        return self.conn.execute("""

            SELECT

                a.created_at,

                u.username,

                a.action,

                a.target,

                a.detail

            FROM audit a

            LEFT JOIN users u

            ON u.id=a.user_id

            ORDER BY a.id DESC

            LIMIT ?

        """, (limit,)).fetchall()

    # ======================================================
    # COPIAS DE SEGURIDAD
    # ======================================================

    def backup(self, session, output_path):

        self._require(

            session,

            ("administrador",)

        )

        output_path = Path(output_path).resolve()

        if output_path.suffix.lower() != ".zip":

            raise AppError(

                "Seleccione un archivo ZIP."

            )

        with tempfile.TemporaryDirectory() as temp:

            snapshot = Path(temp) / "base.sqlite3"

            snapconn = sqlite3.connect(
                str(snapshot)
            )

            try:

                self.conn.backup(snapconn)

            finally:

                snapconn.close()

            with zipfile.ZipFile(

                output_path,

                "w",

                compression=zipfile.ZIP_DEFLATED

            ) as z:

                z.write(
                    snapshot,
                    "base.sqlite3"
                )

                for item in self.files.iterdir():

                    if item.is_file() and re.fullmatch(

                        r"[0-9a-f]{32}\.(pdf|png|jpg|jpeg)",

                        item.name

                    ):

                        z.write(

                            item,

                            f"documentos/{item.name}"

                        )

        self._audit(

            session,

            "GENERAR_RESPALDO",

            "copia_zip"

        )

        return output_path

    # ======================================================
    # RESTAURACIÓN DE RESPALDOS
    # ======================================================

    def restore(self, session, archive):

        self._require(

            session,

            ("administrador",)

        )

        archive = Path(archive)

        if not archive.is_file():

            raise AppError(
                "No se encuentra el respaldo."
            )

        staging = Path(

            tempfile.mkdtemp(

                prefix="restauracion_",

                dir=self.root

            )

        )

        old = self.root / (

            "resguardo_anterior_"

            + uuid.uuid4().hex[:10]

        )

        try:

            with zipfile.ZipFile(archive, "r") as z:

                items = z.infolist()

                if (

                    not items

                    or len(items) > 2000

                    or sum(

                        x.file_size for x in items

                    ) > 200 * 1024 * 1024

                ):

                    raise AppError(
                        "El respaldo excede "
                        "el tamaño permitido."
                    )

                names = {

                    x.filename for x in items

                }

                if (

                    "base.sqlite3" not in names

                    or len(names) != len(items)

                ):

                    raise AppError(
                        "Respaldo incompleto "
                        "o con archivos duplicados."
                    )

                (staging / "documentos").mkdir()

                for info in items:

                    name = info.filename

                    if not (

                        name == "base.sqlite3"

                        or re.fullmatch(

                            r"documentos/[0-9a-f]{32}\.(pdf|png|jpg|jpeg)",

                            name

                        )

                    ) or info.is_dir():

                        raise AppError(

                            "El respaldo contiene "

                            "archivos no permitidos."

                        )

                    destination = staging / (

                        "archivo.sqlite3"

                        if name == "base.sqlite3"

                        else name

                    )

                    with z.open(info) as inp:

                        with destination.open("xb") as out:

                            shutil.copyfileobj(

                                inp,

                                out,

                                1024 * 1024

                            )

            con = sqlite3.connect(

                staging / "archivo.sqlite3"

            )

            try:

                if con.execute(

                    "PRAGMA integrity_check"

                ).fetchone()[0] != "ok":

                    raise AppError(

                        "La base de datos no es válida."

                    )

                tables = {

                    x[0] for x in con.execute("""

                        SELECT name FROM sqlite_master

                        WHERE type='table'

                    """)

                }

                if not {

                    "users",

                    "persons",

                    "documents",

                    "audit"

                }.issubset(tables):

                    raise AppError(

                        "El respaldo no corresponde "

                        "a esta aplicación."

                    )

                docs = con.execute("""

                    SELECT stored_name,file_sha256

                    FROM documents

                """).fetchall()

                for name, digest in docs:

                    f = staging / "documentos" / name

                    if (

                        not re.fullmatch(

                            r"[0-9a-f]{32}\.(pdf|png|jpg|jpeg)",

                            name

                        )

                        or not f.is_file()

                        or hashlib.sha256(

                            f.read_bytes()

                        ).hexdigest() != digest

                    ):

                        raise AppError(

                            "El respaldo tiene documentos "

                            "ausentes o alterados."

                        )

            finally:

                con.close()

            self.close()

            moved = False

            try:

                self.data.rename(old)

                moved = True

                staging.rename(self.data)

            except Exception:

                if (

                    moved

                    and old.exists()

                    and not self.data.exists()

                ):

                    old.rename(self.data)

                raise

            shutil.rmtree(
                old,
                ignore_errors=True
            )

            self.files = self.data / "documentos"

            self.db_path = (

                self.data / "archivo.sqlite3"

            )

            self.conn = sqlite3.connect(

                str(self.db_path)

            )

            self.conn.row_factory = sqlite3.Row

            self.conn.execute(

                "PRAGMA foreign_keys=ON"

            )

            self.conn.execute(

                "PRAGMA busy_timeout=3000"

            )

            return True

        finally:

            if staging.exists():

                shutil.rmtree(

                    staging,

                    ignore_errors=True

                )


# ==========================================================
# FORMULARIOS DE LA INTERFAZ GRÁFICA
# ==========================================================

class Form(tk.Toplevel):

    def __init__(

        self,

        master,

        title,

        specs,

        submit_label="Guardar"

    ):

        super().__init__(master)

        self.title(title)

        self.resizable(False, False)

        self.configure(bg=BG)

        self.result = None

        self.values = {}

        self.entries = {}

        self.transient(master)

        for i, (key, label, opts, default) in enumerate(specs):

            ttk.Label(

                self,

                text=label

            ).grid(

                row=i,

                column=0,

                sticky="w",

                padx=16,

                pady=7

            )

            var = tk.StringVar(value=default)

            self.values[key] = var

            if opts is None:

                widget = ttk.Entry(

                    self,

                    textvariable=var,

                    width=44

                )

                if key in ("password", "old", "new"):

                    widget.configure(show="*")

            else:

                widget = ttk.Combobox(

                    self,

                    textvariable=var,

                    values=opts,

                    state="readonly",

                    width=41

                )

            widget.grid(

                row=i,

                column=1,

                sticky="ew",

                padx=16,

                pady=7

            )

            self.entries[key] = widget

        buttons = ttk.Frame(self)

        buttons.grid(

            row=len(specs),

            column=0,

            columnspan=2,

            padx=14,

            pady=16,

            sticky="e"

        )

        ttk.Button(

            buttons,

            text="Cancelar",

            command=self.destroy

        ).pack(side="right", padx=5)

        ttk.Button(

            buttons,

            text=submit_label,

            command=self.finish

        ).pack(side="right", padx=5)

        self.grab_set()

        self.update_idletasks()

        self.lift()

        self.focus_force()

        if self.entries:

            list(

                self.entries.values()

            )[0].focus_set()

    def finish(self):

        self.result = {

            k: v.get().strip()

            for k, v in self.values.items()

        }

        self.destroy()


def dialog_values(root, title, specs):

    dialog = Form(
        root,
        title,
        specs
    )

    root.wait_window(dialog)

    return dialog.result


# ==========================================================
# VENTANA PRINCIPAL DEL SISTEMA SIGED
# ==========================================================

class DesktopApp(tk.Tk):

    def __init__(self):

        super().__init__()

        self.title(

            "SIGED - Sistema de Gestión Documental Educativa"

        )

        self.geometry("1200x760")

        self.minsize(880, 600)

        self.configure(bg=BG)

        self.repo = Repository(ROOT)

        self.session = None

        self.style = ttk.Style(self)

        try:

            self.style.theme_use("clam")

        except tk.TclError:

            pass

        self.style.configure(

            "TFrame",

            background=BG

        )

        self.style.configure(

            "TLabel",

            background=BG,

            foreground=NAVY,

            font=("Segoe UI", 10)

        )

        self.style.configure(

            "TButton",

            font=("Segoe UI", 10),

            padding=7

        )

        self.style.configure(

            "TNotebook",

            background=BG

        )

        self.style.configure(

            "TNotebook.Tab",

            font=("Segoe UI", 10),

            padding=(12, 9)

        )

        self.style.configure(

            "Treeview",

            rowheight=28,

            font=("Segoe UI", 10)

        )

        self.style.configure(

            "Treeview.Heading",

            font=("Segoe UI", 10, "bold")

        )

        self.protocol(

            "WM_DELETE_WINDOW",

            self._close

        )

        self.show_login()

    def _close(self):

        self.repo.close()

        self.destroy()

    def clear(self):

        for child in self.winfo_children():

            child.destroy()

    def run_action(self, function):

        try:

            return function()

        except (AppError, OSError, ValueError) as exc:

            messagebox.showerror(

                "Operación no completada",

                str(exc),

                parent=self

            )

        except Exception as exc:

            messagebox.showerror(

                "Error inesperado",

                str(exc),

                parent=self

            )

        return None

    # ======================================================
    # PANTALLA DE INICIO DE SESIÓN
    # ======================================================

    def show_login(self):

        self.session = None

        self.clear()

        wrapper = ttk.Frame(

            self,

            padding=40

        )

        wrapper.place(

            relx=0.5,

            rely=0.45,

            anchor="center"

        )

        ttk.Label(

            wrapper,

            text="SIGED",

            font=("Segoe UI", 32, "bold")

        ).grid(

            row=0,

            column=0,

            columnspan=2,

            pady=(10, 4)

        )

        ttk.Label(

            wrapper,

            text="SISTEMA DE GESTIÓN DOCUMENTAL EDUCATIVA",

            font=("Segoe UI", 12, "bold")

        ).grid(

            row=1,

            column=0,

            columnspan=2,

            pady=8

        )

        ttk.Label(

            wrapper,

            text="Proyecto de grado - Ingeniería de Sistemas - UNAD"

        ).grid(

            row=2,

            column=0,

            columnspan=2,

            pady=(0, 24)

        )

        ttk.Label(

            wrapper,

            text="Usuario"

        ).grid(

            row=3,

            column=0,

            sticky="w",

            pady=8

        )

        username = ttk.Entry(

            wrapper,

            width=33

        )

        username.grid(

            row=3,

            column=1,

            pady=8

        )

        ttk.Label(

            wrapper,

            text="Contraseña"

        ).grid(

            row=4,

            column=0,

            sticky="w",

            pady=8

        )

        password = ttk.Entry(

            wrapper,

            show="*",

            width=33

        )

        password.grid(

            row=4,

            column=1,

            pady=8

        )

        need_bootstrap = self.repo.bootstrap_needed()

        label = (

            "Crear primer administrador"

            if need_bootstrap

            else "Iniciar sesión"

        )

        def submit():

            def inner():

                if need_bootstrap:

                    self.repo.bootstrap(

                        username.get(),

                        password.get()

                    )

                    messagebox.showinfo(

                        "Administrador creado",

                        "Cuenta inicial creada correctamente."

                    )

                self.session = self.repo.login(

                    username.get(),

                    password.get()

                )

                self.show_workspace()

            self.run_action(inner)

        ttk.Button(

            wrapper,

            text=label,

            command=submit

        ).grid(

            row=5,

            column=0,

            columnspan=2,

            sticky="ew",

            pady=20

        )

        ttk.Label(

            wrapper,

            text="Contraseña de mínimo 10 caracteres, letras y números."

        ).grid(

            row=6,

            column=0,

            columnspan=2,

            pady=10

        )

        ttk.Label(

            wrapper,

            text="Prototipo académico - Utilizar datos de prueba"

        ).grid(

            row=7,

            column=0,

            columnspan=2

        )

        password.bind(

            "<Return>",

            lambda event: submit()

        )

        username.focus_set()

    # ======================================================
    # MENÚ PRINCIPAL
    # ======================================================

    def show_workspace(self):

        self.clear()

        top = tk.Frame(

            self,

            bg=NAVY,

            height=70

        )

        top.pack(fill="x")

        tk.Label(

            top,

            text="SIGED | GESTIÓN DOCUMENTAL EDUCATIVA",

            bg=NAVY,

            fg="white",

            font=("Segoe UI", 17, "bold")

        ).pack(

            side="left",

            padx=22,

            pady=20

        )

        tk.Button(

            top,

            text="Cerrar sesión",

            bg="#dbe8f5",

            fg=NAVY,

            command=self.show_login,

            relief="flat",

            padx=12

        ).pack(

            side="right",

            padx=18,

            pady=18

        )

        tk.Label(

            top,

            text=f"{self.session.username} - {self.session.role}",

            bg=NAVY,

            fg="#c7ddeb"

        ).pack(

            side="right",

            padx=8

        )

        self.tabs = ttk.Notebook(self)

        self.tabs.pack(

            fill="both",

            expand=True,

            padx=16,

            pady=12

        )

        self.people_tab = ttk.Frame(

            self.tabs,

            padding=12

        )

        self.documents_tab = ttk.Frame(

            self.tabs,

            padding=12

        )

        self.tabs.add(

            self.people_tab,

            text="Estudiantes y personal"

        )

        self.tabs.add(

            self.documents_tab,

            text="Archivo y búsqueda"

        )

        self.build_people()

        self.build_documents()

        if self.session.role != "consulta":

            self.report_tab = ttk.Frame(

                self.tabs,

                padding=12

            )

            self.tabs.add(

                self.report_tab,

                text="Reportes"

            )

            self.build_reports()

        if self.session.role == "administrador":

            self.users_tab = ttk.Frame(

                self.tabs,

                padding=12

            )

            self.backup_tab = ttk.Frame(

                self.tabs,

                padding=12

            )

            self.audit_tab = ttk.Frame(

                self.tabs,

                padding=12

            )

            self.tabs.add(

                self.users_tab,

                text="Usuarios"

            )

            self.tabs.add(

                self.backup_tab,

                text="Respaldos"

            )

            self.tabs.add(

                self.audit_tab,

                text="Auditoría"

            )

            self.build_users()

            self.build_backup()

            self.build_audit()

        bottom = ttk.Frame(

            self,

            padding=(16, 0, 16, 10)

        )

        bottom.pack(fill="x")

        ttk.Label(

            bottom,

            text="SIGED - Prototipo académico - Ingeniería de Sistemas"

        ).pack(side="left")

        ttk.Button(

            bottom,

            text="Cambiar contraseña",

            command=self.change_password

        ).pack(side="right")

    # ======================================================
    # TABLAS DE INFORMACIÓN
    # ======================================================

    def make_tree(self, parent, columns, widths=None):

        wrap = ttk.Frame(parent)

        wrap.pack(

            fill="both",

            expand=True,

            pady=10

        )

        tree = ttk.Treeview(

            wrap,

            columns=columns,

            show="headings",

            selectmode="browse"

        )

        for i, col in enumerate(columns):

            tree.heading(

                col,

                text=col

            )

            tree.column(

                col,

                width=widths[i] if widths else 125,

                minwidth=70,

                stretch=True

            )

        scrollbar_y = ttk.Scrollbar(

            wrap,

            orient="vertical",

            command=tree.yview

        )

        scrollbar_x = ttk.Scrollbar(

            wrap,

            orient="horizontal",

            command=tree.xview

        )

        tree.configure(

            yscrollcommand=scrollbar_y.set,

            xscrollcommand=scrollbar_x.set

        )

        tree.grid(

            row=0,

            column=0,

            sticky="nsew"

        )

        scrollbar_y.grid(

            row=0,

            column=1,

            sticky="ns"

        )

        scrollbar_x.grid(

            row=1,

            column=0,

            sticky="ew"

        )

        wrap.rowconfigure(0, weight=1)

        wrap.columnconfigure(0, weight=1)

        return tree

    def fill_tree(self, tree, rows):

        for item in tree.get_children():

            tree.delete(item)

        for row in rows:

            tree.insert(

                "",

                "end",

                values=tuple(row)

            )

    def current_id(self, tree):

        selection = tree.selection()

        if not selection:

            raise AppError(

                "Seleccione un registro de la tabla."

            )

        return int(

            tree.item(

                selection[0],

                "values"

            )[0]

        )

    # ======================================================
    # MÓDULO DE ESTUDIANTES Y DOCENTES
    # ======================================================

    def build_people(self):

        row = ttk.Frame(self.people_tab)

        row.pack(fill="x")

        ttk.Label(

            row,

            text="Registro de estudiantes y personal",

            font=("Segoe UI", 15, "bold")

        ).pack(

            side="left",

            padx=(0, 14)

        )

        self.person_query = tk.StringVar()

        ttk.Entry(

            row,

            textvariable=self.person_query,

            width=25

        ).pack(

            side="left",

            padx=5

        )

        ttk.Button(

            row,

            text="Buscar",

            command=lambda: self.run_action(

                self.refresh_people

            )

        ).pack(

            side="left",

            padx=5

        )

        if self.session.role != "consulta":

            ttk.Button(

                row,

                text="Agregar persona",

                command=self.add_person

            ).pack(

                side="right",

                padx=4

            )

            ttk.Button(

                row,

                text="Generar constancia",

                command=self.generate_certificate

            ).pack(

                side="right",

                padx=4

            )

        ttk.Button(

            row,

            text="Ver historial",

            command=self.person_history

        ).pack(

            side="right",

            padx=4

        )

        self.people_tree = self.make_tree(

            self.people_tab,

            (

                "ID",

                "Tipo",

                "Nombre",

                "Identificación",

                "Sede",

                "Grado",

                "Cargo"

            ),

            (

                55,

                110,

                235,

                130,

                120,

                80,

                130

            )

        )

        self.refresh_people()

    def refresh_people(self):

        rows = self.repo.list_persons(

            self.session,

            self.person_query.get()

        )

        self.fill_tree(

            self.people_tree,

            [tuple(row) for row in rows]

        )

    def add_person(self):

        values = dialog_values(

            self,

            "Registrar estudiante o personal",

            [

                (

                    "kind",

                    "Tipo de registro",

                    KINDS,

                    "Estudiante"

                ),

                ("name", "Nombre completo", None, ""),

                ("identifier", "Identificación de prueba", None, ""),

                ("sede", "Sede", None, "Siberia"),

                ("grade", "Grado", None, ""),

                ("position", "Cargo", None, "")

            ]

        )

        if values is None:

            return

        def task():

            self.repo.create_person(

                self.session,

                **values

            )

            self.refresh_people()

            if hasattr(self, "report_text"):

                self.refresh_reports()

            messagebox.showinfo(

                "Registro exitoso",

                "Persona registrada correctamente."

            )

        self.run_action(task)

    def person_history(self):

        def task():

            person_id = self.current_id(

                self.people_tree

            )

            rows = self.repo.documents_for_person(

                self.session,

                person_id

            )

            details = "\n".join(

                f"#{r['id']} - {r['doc_year']} - "

                f"{r['doc_type']} - {r['title']}"

                for r in rows

            )

            messagebox.showinfo(

                "Historial documental",

                details or "No hay documentos asociados."

            )

        self.run_action(task)

    def generate_certificate(self):

        def task():

            person_id = self.current_id(

                self.people_tree

            )

            note = simpledialog.askstring(

                "Constancia",

                "Observación adicional:",

                parent=self

            )

            if note is None:

                return

            path = self.repo.create_certificate(

                self.session,

                person_id,

                note

            )

            open_local(path)

            messagebox.showinfo(

                "Constancia generada",

                "Se generó un borrador imprimible. "

                "No tiene validez oficial."

            )

        self.run_action(task)

    # ======================================================
    # MÓDULO DE DOCUMENTOS
    # ======================================================

    def build_documents(self):

        ttk.Label(

            self.documents_tab,

            text="Archivo digital y búsqueda documental",

            font=("Segoe UI", 15, "bold")

        ).pack(

            anchor="w",

            pady=8

        )

        filters = ttk.Frame(

            self.documents_tab

        )

        filters.pack(fill="x", pady=5)

        self.doc_keyword = tk.StringVar()

        self.doc_category = tk.StringVar()

        self.doc_year = tk.StringVar()

        self.doc_type = tk.StringVar()

        self.doc_sede = tk.StringVar()

        fields = [

            (

                "Palabra o nombre",

                self.doc_keyword,

                18

            ),

            (

                "Categoría",

                self.doc_category,

                16

            ),

            ("Año", self.doc_year, 8),

            ("Tipo", self.doc_type, 13),

            ("Sede", self.doc_sede, 13)

        ]

        for idx, (label, var, width) in enumerate(fields):

            pair = ttk.Frame(filters)

            pair.grid(

                row=0,

                column=idx,

                sticky="w",

                padx=5

            )

            ttk.Label(

                pair,

                text=label

            ).pack(anchor="w")

            if idx == 1:

                ttk.Combobox(

                    pair,

                    textvariable=var,

                    values=("",) + CATEGORIES,

                    state="readonly",

                    width=width

                ).pack()

            else:

                ttk.Entry(

                    pair,

                    textvariable=var,

                    width=width

                ).pack()

        actions = ttk.Frame(

            self.documents_tab

        )

        actions.pack(fill="x", pady=6)

        ttk.Button(

            actions,

            text="Buscar documentos",

            command=lambda: self.run_action(

                self.refresh_documents

            )

        ).pack(

            side="left",

            padx=4

        )

        ttk.Button(

            actions,

            text="Abrir archivo",

            command=self.open_document_ui

        ).pack(

            side="left",

            padx=4

        )

        if self.session.role != "consulta":

            ttk.Button(

                actions,

                text="Adjuntar documento",

                command=self.add_document_ui

            ).pack(

                side="right",

                padx=4

            )

        self.doc_tree = self.make_tree(

            self.documents_tab,

            (

                "ID",

                "Título",

                "Categoría",

                "Tipo",

                "Año",

                "Sede",

                "Persona",

                "Nivel de acceso",

                "Archivo"

            ),

            (

                50,

                225,

                105,

                115,

                65,

                120,

                175,

                110,

                160

            )

        )

        self.refresh_documents()

    def refresh_documents(self):

        rows = self.repo.search_documents(

            self.session,

            self.doc_keyword.get(),

            self.doc_category.get(),

            self.doc_year.get(),

            self.doc_type.get(),

            self.doc_sede.get()

        )

        self.fill_tree(

            self.doc_tree,

            [

                (

                    r["id"],

                    r["title"],

                    r["category"],

                    r["doc_type"],

                    r["doc_year"],

                    r["sede"],

                    r["person_name"] or "-",

                    r["access_level"],

                    r["original_name"]

                )

                for r in rows

            ]

        )

    def add_document_ui(self):

        source = filedialog.askopenfilename(

            title="Seleccionar PDF o imagen",

            filetypes=[

                (

                    "Documentos",

                    "*.pdf *.png *.jpg *.jpeg"

                )

            ]

        )

        if not source:

            return

        people = self.repo.list_persons(

            self.session

        )

        opts = ["Sin persona asociada"] + [

            f"{p['id']} - {p['name']} ({p['kind']})"

            for p in people

        ]

        values = dialog_values(

            self,

            "Adjuntar documento",

            [

                (

                    "category",

                    "Categoría",

                    CATEGORIES,

                    "Académico"

                ),

                (

                    "title",

                    "Título",

                    None,

                    Path(source).stem

                ),

                (

                    "doc_type",

                    "Tipo documental",

                    None,

                    "Historial"

                ),

                (

                    "year",

                    "Año",

                    None,

                    str(datetime.now().year)

                ),

                ("sede", "Sede", None, "Siberia"),

                (

                    "person",

                    "Persona asociada",

                    opts,

                    opts[0]

                ),

                (

                    "access_level",

                    "Nivel de acceso",

                    ACCESS,

                    "Reservado"

                ),

                (

                    "description",

                    "Descripción",

                    None,

                    ""

                )

            ]

        )

        if values is None:

            return

        def task():

            raw = values.pop("person")

            person_id = (

                int(raw.split(" - ", 1)[0])

                if raw != "Sin persona asociada"

                else None

            )

            self.repo.add_document(

                self.session,

                source=source,

                person_id=person_id,

                **values

            )

            self.refresh_documents()

            if self.session.role != "consulta":

                self.refresh_reports()

            messagebox.showinfo(

                "Documento almacenado",

                "El documento fue registrado correctamente."

            )

        self.run_action(task)

    def open_document_ui(self):

        def task():

            doc_id = self.current_id(

                self.doc_tree

            )

            path = self.repo.open_document(

                self.session,

                doc_id

            )

            open_local(path)

        self.run_action(task)

    # ======================================================
    # MÓDULO DE REPORTES
    # ======================================================

    def build_reports(self):

        bar = ttk.Frame(self.report_tab)

        bar.pack(fill="x")

        ttk.Label(

            bar,

            text="Reportes e indicadores documentales",

            font=("Segoe UI", 15, "bold")

        ).pack(side="left")

        ttk.Button(

            bar,

            text="Exportar CSV",

            command=self.export_report_ui

        ).pack(side="right", padx=5)

        ttk.Button(

            bar,

            text="Actualizar",

            command=lambda: self.run_action(

                self.refresh_reports

            )

        ).pack(side="right", padx=5)

        self.report_text = tk.Text(

            self.report_tab,

            font=("Consolas", 12),

            height=20,

            wrap="word",

            bg="#f9fbff"

        )

        self.report_text.pack(

            fill="both",

            expand=True,

            pady=14

        )

        self.refresh_reports()

    def refresh_reports(self):

        report = self.repo.report(

            self.session

        )

        texts = [

            "SIGED - REPORTE GENERAL",

            "",

            f"TOTAL DOCUMENTOS: {report['total']}",

            ""

        ]

        for title, key in [

            ("POR CATEGORÍA", "categories"),

            ("POR TIPO DOCUMENTAL", "types"),

            ("POR AÑO", "years"),

            ("PERSONAS REGISTRADAS", "persons")

        ]:

            texts.append(title)

            for line in report[key]:

                texts.append(

                    f"   {line[0]}: {line[1]}"

                )

            texts.append("")

        self.report_text.configure(

            state="normal"

        )

        self.report_text.delete(

            "1.0",

            tk.END

        )

        self.report_text.insert(

            tk.END,

            "\n".join(texts)

        )

        self.report_text.configure(

            state="disabled"

        )

    def export_report_ui(self):

        path = filedialog.asksaveasfilename(

            title="Exportar reporte",

            defaultextension=".csv",

            filetypes=[("CSV", "*.csv")]

        )

        if path:

            def task():

                self.repo.export_report_csv(

                    self.session,

                    path

                )

                messagebox.showinfo(

                    "Reporte exportado",

                    "Archivo CSV generado correctamente."

                )

            self.run_action(task)

    # ======================================================
    # MÓDULO DE ADMINISTRACIÓN
    # ======================================================

    def build_users(self):

        row = ttk.Frame(self.users_tab)

        row.pack(fill="x")

        ttk.Label(

            row,

            text="Administración de usuarios y permisos",

            font=("Segoe UI", 15, "bold")

        ).pack(side="left")

        ttk.Button(

            row,

            text="Crear usuario",

            command=self.add_user

        ).pack(side="right")

        self.user_tree = self.make_tree(

            self.users_tab,

            (

                "ID",

                "Usuario",

                "Rol",

                "Activo",

                "Fecha"

            )

        )

        self.refresh_users()

    def refresh_users(self):

        self.fill_tree(

            self.user_tree,

            [

                tuple(r)

                for r in self.repo.list_users(

                    self.session

                )

            ]

        )

    def add_user(self):

        values = dialog_values(

            self,

            "Crear usuario",

            [

                (

                    "username",

                    "Usuario",

                    None,

                    ""

                ),

                (

                    "password",

                    "Contraseña",

                    None,

                    ""

                ),

                (

                    "role",

                    "Rol",

                    ROLES,

                    "consulta"

                )

            ]

        )

        if values is None:

            return

        def task():

            self.repo.create_user(

                self.session,

                **values

            )

            self.refresh_users()

            messagebox.showinfo(

                "Usuario creado",

                "Usuario registrado correctamente."

            )

        self.run_action(task)

    def change_password(self):

        values = dialog_values(

            self,

            "Cambiar contraseña",

            [

                (

                    "old",

                    "Contraseña anterior",

                    None,

                    ""

                ),

                (

                    "new",

                    "Contraseña nueva",

                    None,

                    ""

                )

            ]

        )

        if values is not None:

            def task():

                self.repo.change_password(

                    self.session,

                    **values

                )

                messagebox.showinfo(

                    "Contraseña",

                    "Contraseña actualizada."

                )

            self.run_action(task)

    # ======================================================
    # MÓDULO DE COPIAS DE SEGURIDAD
    # ======================================================

    def build_backup(self):

        ttk.Label(

            self.backup_tab,

            text="Copias de seguridad y restauración",

            font=("Segoe UI", 15, "bold")

        ).pack(anchor="w", pady=12)

        ttk.Label(

            self.backup_tab,

            text="Permite proteger y recuperar la información documental."

        ).pack(anchor="w", pady=8)

        ttk.Button(

            self.backup_tab,

            text="Generar copia de seguridad",

            command=self.backup_ui

        ).pack(anchor="w", pady=8)

        ttk.Button(

            self.backup_tab,

            text="Restaurar copia de seguridad",

            command=self.restore_ui

        ).pack(anchor="w", pady=8)

        ttk.Label(

            self.backup_tab,

            text="No publique respaldos ni datos personales en GitHub."

        ).pack(anchor="w", pady=8)

    def backup_ui(self):

        path = filedialog.asksaveasfilename(

            title="Guardar respaldo",

            defaultextension=".zip",

            initialfile="respaldo_siged.zip",

            filetypes=[("ZIP", "*.zip")]

        )

        if path:

            def task():

                self.repo.backup(

                    self.session,

                    path

                )

                messagebox.showinfo(

                    "Respaldo",

                    "Copia de seguridad generada correctamente."

                )

            self.run_action(task)

    def restore_ui(self):

        path = filedialog.askopenfilename(

            title="Seleccionar respaldo",

            filetypes=[("ZIP", "*.zip")]

        )

        if not path:

            return

        if not messagebox.askyesno(

            "Advertencia",

            "La restauración reemplazará los datos actuales.\n"

            "¿Confirma que tiene otra copia y desea continuar?"

        ):

            return

        def task():

            self.repo.restore(

                self.session,

                path

            )

            messagebox.showinfo(

                "Restauración",

                "Información restaurada correctamente."

            )

            self.show_login()

        self.run_action(task)

    # ======================================================
    # MÓDULO DE AUDITORÍA
    # ======================================================

    def build_audit(self):

        row = ttk.Frame(

            self.audit_tab

        )

        row.pack(fill="x")

        ttk.Label(

            row,

            text="Registro de actividades del sistema",

            font=("Segoe UI", 15, "bold")

        ).pack(side="left")

        ttk.Button(

            row,

            text="Actualizar",

            command=lambda: self.run_action(

                self.refresh_audit

            )

        ).pack(side="right")

        self.audit_tree = self.make_tree(

            self.audit_tab,

            (

                "Fecha",

                "Usuario",

                "Acción",

                "Destino",

                "Detalle"

            ),

            (

                200,

                110,

                170,

                160,

                180

            )

        )

        self.refresh_audit()

    def refresh_audit(self):

        self.fill_tree(

            self.audit_tree,

            [

                tuple(x)

                for x in self.repo.audit_log(

                    self.session

                )

            ]

        )


# ==========================================================
# EJECUCIÓN PRINCIPAL DEL SISTEMA
# ==========================================================

if __name__ == "__main__":

    app = DesktopApp()

    app.mainloop()
