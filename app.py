import os
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from flask_caching import Cache
from dotenv import load_dotenv

# 1. Load configuration from .env
load_dotenv()

app = Flask(__name__)

# 2. Configuration - Database, JWT, and Redis
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///users_task4.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET_KEY', 'prodigy-task4-secret')

# Redis Cache Config
app.config['CACHE_TYPE'] = 'RedisCache'
app.config['CACHE_REDIS_HOST'] = os.getenv('REDIS_HOST', 'localhost')
app.config['CACHE_REDIS_PORT'] = os.getenv('REDIS_PORT', 6379)
app.config['CACHE_DEFAULT_TIMEOUT'] = 300

# 3. Initialize Extensions
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
jwt = JWTManager(app)
cache = Cache(app)

# 4. Database Model
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), default='user')

with app.app_context():
    db.create_all()

# --- AUTH ROUTES (From Task 03) ---

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    hashed_pw = bcrypt.generate_password_hash(data['password']).decode('utf-8')
    new_user = User(username=data['username'], password=hashed_pw, role=data.get('role', 'user'))
    db.session.add(new_user)
    db.session.commit()
    
    # Invalidate cache so new user shows up in lists
    cache.delete('all_users_list')
    return jsonify({"message": "User registered successfully"}), 201

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    user = User.query.filter_by(username=data.get('username')).first()
    if user and bcrypt.check_password_hash(user.password, data.get('password')):
        token = create_access_token(identity=user.username)
        return jsonify(access_token=token), 200
    return jsonify({"message": "Invalid credentials"}), 401

# --- CACHED ROUTES (Task 04 Requirement) ---

# 

@app.route('/users', methods=['GET'])
@cache.cached(timeout=60, key_prefix='all_users_list') # Cache for 60 seconds
def get_users():
    # This print only appears in terminal when cache is empty
    print("DATABASE FETCH: Getting users from SQL...") 
    users = User.query.all()
    return jsonify([{"username": u.username, "role": u.role} for u in users]), 200

@app.route('/profile', methods=['GET'])
@jwt_required()
@cache.memoize(timeout=30) # Cache individual profile for 30 seconds
def profile():
    current_user = get_jwt_identity()
    user = User.query.filter_by(username=current_user).first()
    return jsonify({"username": user.username, "role": user.role}), 200

# --- CACHE INVALIDATION (Task 04 Requirement) ---

@app.route('/clear-cache', methods=['POST'])
@jwt_required()
def clear_cache():
    current_user = get_jwt_identity()
    user = User.query.filter_by(username=current_user).first()
    
    if user.role == 'admin':
        cache.clear() # Clears all Redis data for this app
        return jsonify({"message": "Global cache cleared by admin"}), 200
    return jsonify({"error": "Admin only"}), 403

if __name__ == '__main__':
    app.run(debug=True)