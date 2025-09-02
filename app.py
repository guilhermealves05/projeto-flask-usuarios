import os
from typing import Optional, Tuple, List
import bcrypt
import psycopg
from dotenv import load_dotenv
from flask import Flask, jsonify, request, render_template, redirect, url_for, flash
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

# Carrega as variáveis de ambiente
load_dotenv()

# --- Configuração da Aplicação ---
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET", "dev-secret-key")
DATABASE_URL = os.getenv("DATABASE_URL")
pool = ConnectionPool(conninfo=DATABASE_URL)

# --- Funções Auxiliares (Banco de Dados e Senha) ---

def db_query(sql: str, params: Optional[Tuple] = None) -> List[dict]:
    with pool.connection() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute(sql, params or ())
            return cur.fetchall()

def db_execute(sql: str, params: Optional[Tuple] = None, returning: bool = False):
    with pool.connection() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute(sql, params or ())
            if returning:
                return cur.fetchall()
        conn.commit()

def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

# --- Rotas da Interface Web (HTML) ---

@app.get("/")
def index():
    return redirect(url_for("users_page"))

@app.get("/users/page")
def users_page():
    """Renderiza a página de listagem de usuários com busca."""
    q = (request.args.get("q") or "").strip()
    if q:
        like_query = f"%{q}%"
        rows = db_query(
            "SELECT id, nome, email FROM usuarios WHERE nome ILIKE %s OR email ILIKE %s ORDER BY id;",
            (like_query, like_query),
        )
    else:
        rows = db_query("SELECT id, nome, email FROM usuarios ORDER BY id;")
    
    return render_template("users_page.html", users=rows, q=q)

@app.get("/users/new")
def users_new_form():
    """Renderiza o formulário de cadastro."""
    return render_template("users_new.html")

@app.post("/users/form")
def users_create_from_form():
    """Recebe dados do formulário e cria um novo usuário."""
    try:
        nome = (request.form.get("nome") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        senha = request.form.get("senha") or ""

        if not all([nome, email, senha]):
            flash("Nome, email e senha são obrigatórios.", "error")
            return redirect(url_for("users_new_form"))

        senha_hash = hash_password(senha)
        db_execute(
            "INSERT INTO usuarios (nome, email, senha) VALUES (%s, %s, %s);",
            (nome, email, senha_hash)
        )
        flash(f"Usuário '{email}' criado com sucesso!", "success")
        return redirect(url_for("users_page"))
    except psycopg.errors.UniqueViolation:
        flash("Este email já está cadastrado.", "error")
        return redirect(url_for("users_new_form"))
    except Exception as e:
        flash(f"Erro inesperado: {e}", "error")
        return redirect(url_for("users_new_form"))

@app.get("/users/<int:user_id>/edit")
def users_edit_form(user_id: int):
    """Renderiza o formulário de edição para um usuário."""
    user = db_query("SELECT id, nome, email FROM usuarios WHERE id = %s;", (user_id,))
    if not user:
        flash("Usuário não encontrado.", "error")
        return redirect(url_for("users_page"))
    return render_template("users_edit.html", user=user[0])

@app.post("/users/<int:user_id>/edit")
def users_update_from_form(user_id: int):
    """Atualiza um usuário a partir do formulário de edição."""
    try:
        nome = (request.form.get("nome") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        senha = request.form.get("senha") or ""

        if not nome or not email:
            flash("Nome e email são obrigatórios.", "error")
            return redirect(url_for("users_edit_form", user_id=user_id))

        sets, params = ["nome = %s", "email = %s"], [nome, email]
        if senha:
            sets.append("senha = %s")
            params.append(hash_password(senha))
        
        params.append(user_id)
        sql = f"UPDATE usuarios SET {', '.join(sets)} WHERE id = %s;"
        db_execute(sql, tuple(params))

        flash("Usuário atualizado com sucesso!", "success")
        return redirect(url_for("users_page"))
    except psycopg.errors.UniqueViolation:
        flash("Este email já pertence a outro usuário.", "error")
        return redirect(url_for("users_edit_form", user_id=user_id))
    except Exception as e:
        flash(f"Erro ao atualizar: {e}", "error")
        return redirect(url_for("users_edit_form", user_id=user_id))

@app.post("/users/<int:user_id>/delete")
def users_delete_from_form(user_id: int):
    """Deleta um usuário."""
    try:
        db_execute("DELETE FROM usuarios WHERE id = %s;", (user_id,))
        flash("Usuário deletado com sucesso!", "success")
    except Exception as e:
        flash(f"Erro ao deletar usuário: {e}", "error")
    return redirect(url_for("users_page"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)