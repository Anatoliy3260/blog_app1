from flask import Flask, render_template, request, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
import jwt
import datetime
from functools import wraps

# Инициализация приложения
app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///blog.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Инициализация расширений
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Пожалуйста, войдите для доступа к этой странице.'


# Модель пользователя
class Users(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    token = db.Column(db.String(500), nullable=True)
    token_expiration = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)

    def __repr__(self):
        return f'<User {self.username}>'


@login_manager.user_loader
def load_user(user_id):
    return Users.query.get(int(user_id))


# Генерация токена
def generate_token(user):
    token = jwt.encode({
        'username': user.username,
        'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    }, app.config['SECRET_KEY'], algorithm="HS256")

    user.token = token
    user.token_expiration = datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    db.session.commit()

    return token


# Проверка срока действия токена
def is_token_valid(user):
    if user.token_expiration and user.token_expiration > datetime.datetime.utcnow():
        return True
    return False


# Маршруты
@app.route('/')
@app.route('/home')
def home():
    return render_template('home.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']

        # Проверка существующего пользователя
        existing_user = Users.query.filter(
            (Users.username == username) | (Users.email == email)
        ).first()

        if existing_user:
            flash('Пользователь с таким именем или email уже существует')
            return redirect(url_for('register'))

        # Хеширование пароля и создание пользователя
        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        new_user = Users(username=username, email=email, password=hashed_password)

        db.session.add(new_user)
        db.session.commit()

        flash('Регистрация прошла успешно! Теперь вы можете войти.')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('home'))

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        user = Users.query.filter_by(username=username).first()

        if user and bcrypt.check_password_hash(user.password, password):
            # Генерация токена и вход
            token = generate_token(user)
            login_user(user)
            flash('Вход выполнен успешно!')
            return redirect(url_for('dashboard', token=token))
        else:
            flash('Неверное имя пользователя или пароль')

    return render_template('login.html')


@app.route('/dashboard')
@login_required
def dashboard():
    # Проверка срока действия токена
    if not is_token_valid(current_user):
        flash('Срок действия токена истек.Пожалуйста, войдите снова.')
        return redirect(url_for('login'))

    return render_template('dashboard.html', user=current_user)


@app.route('/logout')
@login_required
def logout():
    # Очистка токена и выход
    current_user.token = None
    current_user.token_expiration = None
    db.session.commit()
    logout_user()
    flash('Вы вышли из системы')
    return redirect(url_for('home'))


# Создание таблиц
def create_tables():
    with app.app_context():
        db.create_all()
        print("Таблицы базы данных созданы успешно!")


if __name__ == '__main__':
    create_tables()
    app.run(debug=True)