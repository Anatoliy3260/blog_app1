from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_user, logout_user, current_user, login_required
import jwt
import datetime
from functools import wraps
from app import db, bcrypt
from models import Users
from config import Config

auth_bp = Blueprint('auth', __name__)


# Декоратор для проверки токена
def token_required(f):
    f

    def decorated(*args, **kwargs):
        token = request.args.get('token')

        if not token:
            flash('Требуется токен для доступа')
            return redirect(url_for('auth.login'))

        try:
            data = jwt.decode(token, Config.SECRET_KEY, algorithms=["HS256"])
            user = Users.query.filter_by(username=data['username']).first()
            if not user or user.token != token:
                raise ValueError('Неверный токен')
        except Exception as e:
            flash(f'Ошибка токена: {str(e)}')
            return redirect(url_for('auth.login'))

        return f(*args, **kwargs)

    return decorated


# Генерация токена
def generate_token(user):
    token = jwt.encode({
        'username': user.username,
        'exp': datetime.datetime.utcnow() + Config.JWT_ACCESS_TOKEN_EXPIRES
    }, Config.SECRET_KEY, algorithm="HS256")

    user.token = token
    user.token_expiration = datetime.datetime.utcnow() + Config.JWT_ACCESS_TOKEN_EXPIRES
    db.session.commit()

    return token


# Проверка срока действия токена
def is_token_valid(user):
    if user.token_expiration and user.token_expiration > datetime.datetime.utcnow():
        return True
    return False


# 02: Страница регистрации
@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']

        # Проверка на существующего пользователя
        existing_user = Users.query.filter(
            (Users.username == username) | (Users.email == email)
        ).first()

        if existing_user:
            flash('Пользователь с таким именем или email уже существует')
            return redirect(url_for('auth.register'))

        # Хеширование пароля
        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        # Создание нового пользователя
        new_user = Users(username=username, email=email, password=hashed_password)
        db.session.add(new_user)
        db.session.commit()

        flash('Регистрация прошла успешно! Теперь вы можете войти.')
        return redirect(url_for('auth.login'))

    return render_template('register.html')


# 03: Страница логина
@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('main.home'))

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        user = Users.query.filter_by(username=username).first()

        if user and bcrypt.check_password_hash(user.password, password):
            # 08: Генерация токена для пользователя
            token = generate_token(user)
            login_user(user)

            flash('Вход выполнен успешно!')
            # 07: Перенаправление на основную страницу с токеном
            return redirect(url_for('auth.dashboard', token=token))
        else:
            flash('Неверное имя пользователя или пароль')

    return render_template('login.html')


# 07: Основная страница после логина
@auth_bp.route('/dashboard')
@login_required
def dashboard():
    # 09: Проверка срока действия токена
    if not is_token_valid(current_user):
        flash('Срок действия токена истек. Пожалуйста, войдите снова.')
        return redirect(url_for('auth.login'))

    return render_template('dashboard.html', user=current_user)


@auth_bp.route('/logout')


@login_required
def logout():
    # Очистка токена при выходе
    current_user.token = None
    current_user.token_expiration = None
    db.session.commit()

    logout_user()
    flash('Вы вышли из системы')
    return redirect(url_for('main.home'))