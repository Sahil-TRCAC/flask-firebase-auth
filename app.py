import os
from functools import wraps
from flask import Flask, request, jsonify, session, render_template, redirect, url_for
from flask_cors import CORS
from dotenv import load_dotenv
import firebase_admin
from firebase_admin import credentials, auth
import traceback
import secrets

# Load environment variables
load_dotenv()

# Initialize Flask app
app = Flask(__name__)

# Set secret key - with better error handling
secret_key = os.getenv('FLASK_SECRET_KEY')
if not secret_key:
    # Generate a temporary secret key for development
    secret_key = secrets.token_hex(32)
    print("⚠️ WARNING: No FLASK_SECRET_KEY found in .env file")
    print(f"⚠️ Using temporary key: {secret_key}")
    print("⚠️ For production, set a permanent key in .env file")
else:
    print("✅ Secret key loaded from .env")

app.secret_key = secret_key

# Configure session settings
app.config['SESSION_COOKIE_SECURE'] = False  # Set to True if using HTTPS
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = 3600  # 1 hour

CORS(app, origins=["http://localhost:5000", "http://localhost:8080"], supports_credentials=True)

# Initialize Firebase Admin SDK with error handling
try:
    # Check if serviceAccountKey.json exists
    if not os.path.exists('serviceAccountKey.json'):
        raise FileNotFoundError("serviceAccountKey.json not found in project root")
    
    cred = credentials.Certificate('serviceAccountKey.json')
    firebase_admin.initialize_app(cred)
    print("✅ Firebase Admin SDK initialized successfully")
except Exception as e:
    print(f"❌ Firebase initialization failed: {str(e)}")
    print("Make sure serviceAccountKey.json is in the correct location")

def verify_firebase_token(id_token):
    """
    Verify Firebase ID token and return decoded token.
    """
    try:
        if not id_token:
            print("No token provided")
            return None
            
        # Verify the ID token
        decoded_token = auth.verify_id_token(id_token)
        
        # Print for debugging (remove in production)
        print(f"Token verified for user: {decoded_token.get('email')}")
        
        return {
            'uid': decoded_token.get('uid'),
            'email': decoded_token.get('email'),
            'name': decoded_token.get('name', ''),
            'picture': decoded_token.get('picture', '')
        }
    except auth.InvalidIdTokenError as e:
        print(f"Invalid ID token: {str(e)}")
        return None
    except auth.ExpiredIdTokenError as e:
        print(f"Expired ID token: {str(e)}")
        return None
    except Exception as e:
        print(f"Token verification failed: {str(e)}")
        print(traceback.format_exc())
        return None

def login_required(f):
    """Decorator to protect routes that require authentication"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

@app.route('/')
def index():
    """Home page - shows login if not authenticated"""
    return render_template('index.html')

@app.route('/dashboard')
@login_required
def dashboard():
    """Protected dashboard - only accessible after login"""
    return render_template('dashboard.html', user=session.get('user'))

@app.route('/api/auth/google', methods=['POST'])
def google_login():
    """
    API endpoint for Firebase Google Login.
    """
    try:
        data = request.get_json()
        print(f"Received request")  # Debug log
        
        id_token = data.get('id_token')
        
        if not id_token:
            print("No id_token in request")
            return jsonify({'error': 'ID token is required'}), 400
        
        # Verify the Firebase token
        user_data = verify_firebase_token(id_token)
        
        if not user_data:
            print("Token verification failed")
            return jsonify({'error': 'Invalid or expired token'}), 401
        
        print(f"User verified: {user_data['email']}")
        
        # Store user info in session
        session.clear()  # Clear any existing session
        session['user'] = user_data
        session.permanent = True
        
        print(f"Session created for user: {session.get('user')}")
        
        return jsonify({
            'success': True,
            'user': user_data,
            'message': 'Login successful'
        }), 200
        
    except Exception as e:
        print(f"Unexpected error: {str(e)}")
        print(traceback.format_exc())
        return jsonify({'error': str(e)}), 500

@app.route('/api/auth/logout', methods=['POST'])
def logout():
    """Logout endpoint - clears session"""
    session.clear()
    return jsonify({'success': True, 'message': 'Logged out'}), 200

@app.route('/api/auth/session', methods=['GET'])
def check_session():
    """Check if user is currently authenticated"""
    if 'user' in session:
        return jsonify({'authenticated': True, 'user': session['user']}), 200
    return jsonify({'authenticated': False}), 200

if __name__ == '__main__':
    # Print configuration on startup
    print("\n" + "="*50)
    print("🚀 Flask App Starting...")
    print(f"🔑 Secret key set: {'Yes' if app.secret_key else 'No'}")
    print(f"🔥 Firebase initialized: {'Yes' if firebase_admin._apps else 'No'}")
    print(f"📍 Running on: http://localhost:5000")
    print("="*50 + "\n")
    
    app.run(debug=True, port=5000)