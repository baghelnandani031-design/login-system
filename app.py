from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import logging  # 1. Logging module import karein

app = Flask(__name__)
app.config['SECRET_KEY'] = 'taskflow_secret_key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///taskflow.db'

# 2. Logging Setup (Isse logs terminal par dikhenge)
logging.basicConfig(level=logging.INFO, 
                    format='%(asctime)s - %(levelname)s - %(message)s')

db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

# --- Routes ---

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/signup', methods=['POST'])
def signup():
    username = request.form.get('username')
    email = request.form.get('email')
    password = request.form.get('password')
    
    hashed_pw = generate_password_hash(password, method='pbkdf2:sha256')
    new_user = User(username=username, email=email, password=hashed_pw)
    
    db.session.add(new_user)
    db.session.commit()
    
    # 3. Signup Log
    app.logger.info(f"SUCCESS: New user registered - Username: {username}, Email: {email}")
    
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        user = User.query.filter_by(email=email).first()
        
        if user and check_password_hash(user.password, password):
            session['user_id'] = user.id
            session['user_name'] = user.username
            
            # 4. Login Success Log
            app.logger.info(f"LOGIN: User '{user.username}' logged in successfully.")
            return redirect(url_for('dashboard'))
        else:
            # 5. Login Failure Log (Security ke liye achha hai)
            app.logger.warning(f"FAILED LOGIN: Attempt with email {email}")
        
    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', name=session['user_name'])

@app.route('/logout')
def logout():
    user_name = session.get('user_name')
    session.clear() 
    
    # 6. Logout Log
    app.logger.info(f"LOGOUT: User '{user_name}' logged out.")
    return redirect(url_for('login'))

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)