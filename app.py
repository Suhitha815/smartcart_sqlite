# app.py
# ---------------------------------------------------------
#  Admin Signup + OTP + Password Hash
# ---------------------------------------------------------

from flask import Flask, render_template, request, redirect, session, flash,url_for,make_response
from flask_mail import Mail, Message
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
import bcrypt
import random
import config
import os
import razorpay
import traceback
from utils.pdf_generator import generate_pdf
from werkzeug.utils import secure_filename
from itsdangerous import URLSafeTimedSerializer
from datetime import datetime, timedelta

app = Flask(__name__)
app.secret_key = config.SECRET_KEY
serializer = URLSafeTimedSerializer(app.secret_key)

razorpay_client = razorpay.Client(auth=(config.RAZORPAY_KEY_ID, config.RAZORPAY_KEY_SECRET))


# ---------------- EMAIL CONFIGURATION ----------------
app.config['MAIL_SERVER'] = config.MAIL_SERVER
app.config['MAIL_PORT'] = config.MAIL_PORT
app.config['MAIL_USE_TLS'] = config.MAIL_USE_TLS
app.config['MAIL_USERNAME'] = config.MAIL_USERNAME
app.config['MAIL_PASSWORD'] = config.MAIL_PASSWORD
app.config['MAIL_DEFAULT_SENDER'] = config.MAIL_DEFAULT_SENDER

mail = Mail(app)


# ---------------- DB CONNECTION FUNCTION --------------
def get_db_connection():
    conn = sqlite3.connect('smartcart.db')  # your database file name
    conn.row_factory = sqlite3.Row  # allows dict-style access like MySQL
    return conn


# ---------------------------------------------------------
# ROUTE 1: ADMIN SIGNUP (SEND OTP)
# ---------------------------------------------------------
@app.route('/admin-signup', methods=['GET', 'POST'])
def admin_signup():


     #  clear admin login session
    # session.pop('admin_id', None)
    # session.pop('admin_name', None)
    # session.pop('admin_email', None)


    # Show form
    if request.method == "GET":
        return render_template("admin/admin_signup.html")

    # POST → Process signup
    name = request.form['name']
    email = request.form['email']

    #  Check if admin email already exists
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT admin_id FROM admin WHERE email=?", (email,))
    existing_admin = cursor.fetchone()
    cursor.close()
    conn.close()

    if existing_admin:
        flash("This email is already registered. Please login instead.", "danger")
        return redirect('/admin-signup')

    #  Save user input temporarily in session
    session['signup_name'] = name
    session['signup_email'] = email

    #  Generate OTP and store in session
    otp = random.randint(100000, 999999)
    session['otp'] = otp

    # Send OTP Email
    message = Message(
        subject="SmartCart Admin OTP",
        sender=config.MAIL_USERNAME,
        recipients=[email]
    )
    message.body = f"Your OTP for SmartCart Admin Registration is: {otp}"
    mail.send(message)

    flash("OTP sent to your email!", "success")
    return redirect('/verify-otp')



# ---------------------------------------------------------
# ROUTE 2: DISPLAY OTP PAGE
# ---------------------------------------------------------
# @app.route('/verify-otp', methods=['GET'])
# def verify_otp_get():
#     return render_template("admin/verify_otp.html")



# ---------------------------------------------------------
# ROUTE 3: VERIFY OTP + SAVE ADMIN
# ---------------------------------------------------------
@app.route('/verify-otp', methods=['GET','POST'])
def verify_otp():
    if request.method == 'GET':
        return render_template("admin/verify_otp.html")
    #User submitted OTP + Password
    user_otp = request.form['otp']
    password = request.form['password']

    # Compare OTP
    if str(session.get('otp')) != str(user_otp):
        flash("Invalid OTP. Try again!", "danger")
        return redirect('/verify-otp')

    # Hash password using bcrypt (COMPATIBLE WITH LOGIN)
    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    # Insert admin into database
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO admin (name, email, password) VALUES (?, ?, ?)",
        (session['signup_name'], session['signup_email'], hashed_password)
    )
    conn.commit()
    cursor.close()
    conn.close()

    # Clear temporary session data
    session.pop('otp', None)
    session.pop('signup_name', None)
    session.pop('signup_email', None)

    flash("Admin Registered Successfully!", "success")
    return redirect('/admin-login')
    # if request.method == 'GET':
    #     return render_template("admin/verify_otp.html")

    # entered_otp = request.form['otp']
    # password = request.form['password']
    # # confirm_password = request.form['confirm_password']
    
    # entered_otp = request.form.get('otp')
    # session_otp = session.get('otp')
    # if not session_otp:
    #     flash("Session expired. Please register again.", "danger")
    #     return redirect('/admin-signup')
    # if str(entered_otp).strip() != str(session_otp).strip():
    #     flash("Invalid OTP!", "danger")
    #     return redirect('/verify-otp')



    # temp_user = session.get('temp_user')

    # if not temp_user:
    #     flash("Session expired. Please register again.", "danger")
    #     return redirect('/admin-signup')

    # hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

    # conn = get_db_connection()
    # cursor = conn.cursor()

    # cursor.execute("""
    #     INSERT INTO admin 
    #     (name, email)
    #     VALUES (%s, %s)
    # """, (
    #     temp_user['name'],
    #     temp_user['email'],
    #     hashed_password
    # ))

    # conn.commit()
    # cursor.close()
    # conn.close()

    # # Clear session
    # session.pop('temp_user', None)
    # session.pop('otp', None)

    # flash("Account created successfully! Please login.", "success")
    # return redirect('/admin-login')
# ROUTE 4: ADMIN LOGIN PAGE (GET + POST)
# =================================================================


@app.route('/admin-login', methods=['GET', 'POST'])
def admin_login():

    # Show login page
    if request.method == 'GET':
        session.pop('admin_id', None)
        return render_template("admin/admin_login.html")

    # POST → Validate login
    email = request.form['email']
    password = request.form['password']
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM admin WHERE email=?", (email,))
    row = cursor.fetchone()

    cursor.close()
    conn.close()

    # Check if admin exists
    if not row:
        flash("Email not found! Please register first.", "danger")
        return redirect('/admin-login')
    
    # Convert SQLite Row to dictionary (so logic remains SAME)
    admin = dict(row)

    stored_password = admin.get('password')

    # convert both to bytes
    password_bytes = password.encode('utf-8')
    stored_password_bytes = stored_password if isinstance(stored_password, bytes) else stored_password.encode('utf-8')

    if not bcrypt.checkpw(password_bytes, stored_password_bytes):
        flash("Incorrect password!", "danger")
        return redirect('/admin-login')

    session['admin_id'] = admin['admin_id']
    session['admin_name'] = admin['name']
    session['admin_email'] = admin['email']

    flash("Login Successful!", "success")
    return redirect('/admin-dashboard')



# =================================================================
# ROUTE 5: ADMIN DASHBOARD (PROTECTED ROUTE)
# =================================================================
@app.route('/admin-dashboard')
def admin_dashboard():

    # Protect dashboard → Only logged-in admin can access
    if 'admin_id' not in session:
        flash("Please login to access dashboard!", "danger")
        return redirect('/admin-login')

    # Send admin name to dashboard UI
    return render_template("admin/dashboard.html", admin_name=session['admin_name'])



# =================================================================
# ROUTE 6: ADMIN LOGOUT
# =================================================================
@app.route('/admin-logout')
def admin_logout():

    # Clear admin session
    session.pop('admin_id', None)
    session.pop('admin_name', None)
    session.pop('admin_email', None)

    flash("Logged out successfully.", "success")
    return redirect('/admin-login')


# ------------------- IMAGE UPLOAD PATH -------------------
UPLOAD_FOLDER = 'static/uploads/product_images'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

#os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)



# ROUTE 7: SHOW ADD PRODUCT PAGE (Protected Route)
# =================================================================
@app.route('/admin/add-item', methods=['GET'])
def add_item_page():

    # Only logged-in admin can access
    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    return render_template("admin/add_item.html")



# =================================================================
# ROUTE 8: ADD PRODUCT INTO DATABASE
# =================================================================
@app.route('/admin/add-item', methods=['POST'])
def add_item():

    # Check admin session
    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    # 1️⃣ Get form data
    name = request.form['name']
    description = request.form['description']
    category = request.form['category']
    price = request.form['price']
    image_file = request.files['image']

    # 2️⃣ Validate image upload
    if image_file.filename == "":
        flash("Please upload a product image!", "danger")
        return redirect('/admin/add-item')

    # 3️⃣ Secure the file name
    filename = secure_filename(image_file.filename)

    # 4️⃣ Create full path
    image_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)

    # 5️⃣ Save image into folder
    image_file.save(image_path)

    # 6️⃣ Insert product into database
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO products (name, description, category, price, image) VALUES (?, ?, ?, ?, ?)",
        (name, description, category, price, filename)
    )

    conn.commit()
    cursor.close()
    conn.close()

    flash("Product added successfully!", "success")
    return redirect('/admin/add-item')

 #ROUTE 9: DISPLAY ALL PRODUCTS (Admin)
# =================================================================
# @app.route('/admin/item-list')
# def item_list():

#     # Check admin session
#     if 'admin_id' not in session:
#         flash("Please login first!", "danger")
#         return redirect('/admin-login')

#     conn = get_db_connection()
#     cursor = conn.cursor()

#     cursor.execute("SELECT * FROM products")
#     products = cursor.fetchall()

#     cursor.close()
#     conn.close()

# # Convert rows to list of dictionaries (like MySQL dictionary=True)
#   products = [dict(row) for row in rows]

#     return render_template("admin/item_list.html", products=products)



#=================================================================
# ROUTE 10: VIEW SINGLE PRODUCT DETAILS
# =================================================================
@app.route('/admin/view-item/<int:item_id>')
def view_item(item_id):

    # Check admin session
    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM products WHERE product_id = ?", (item_id,))
    row = cursor.fetchone()

    cursor.close()
    conn.close()

    if not row:
        flash("Product not found!", "danger")
        return redirect('/admin/item-list')
    
    # Convert SQLite Row to dictionary
    product = dict(row)

    return render_template("admin/view_item.html", product=product)




# ROUTE 11: SHOW UPDATE FORM WITH EXISTING DATA
# =================================================================
@app.route('/admin/update-item/<int:item_id>', methods=['GET'])
def update_item_page(item_id):

    # Check login
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    # Fetch product data
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM products WHERE product_id = ?", (item_id,))
    row = cursor.fetchone()

    cursor.close()
    conn.close()

    if not row:
        flash("Product not found!", "danger")
        return redirect('/admin/item-list')
    # Convert SQLite Row to dictionary
    product = dict(row)

    return render_template("admin/update_item.html", product=product)




# ROUTE:12 UPDATE PRODUCT + OPTIONAL IMAGE REPLACE
# =================================================================
@app.route('/admin/update-item/<int:item_id>', methods=['POST'])
def update_item(item_id):

    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    # 1️⃣ Get updated form data
    name = request.form['name']
    description = request.form['description']
    category = request.form['category']
    price = request.form['price']

    new_image = request.files['image']

    # 2️⃣ Fetch old product data
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM products WHERE product_id = ?", (item_id,))
    row = cursor.fetchone()

    if not row:
        flash("Product not found!", "danger")
        cursor.close()
        conn.close()
        return redirect('/admin/item-list')
    
    # Convert SQLite Row to dictionary
    product = dict(row)
    old_image_name = product['image']

    # 3️⃣ If admin uploaded a new image → replace it
    if new_image and new_image.filename != "":
        
        # Secure filename
        from werkzeug.utils import secure_filename
        new_filename = secure_filename(new_image.filename)

        # Save new image
        new_image_path = os.path.join(app.config['UPLOAD_FOLDER'], new_filename)
        new_image.save(new_image_path)

        # Delete old image file
        old_image_path = os.path.join(app.config['UPLOAD_FOLDER'], old_image_name)
        if os.path.exists(old_image_path):
            os.remove(old_image_path)

        final_image_name = new_filename

    else:
        # No new image uploaded → keep old one
        final_image_name = old_image_name

    # 4️⃣ Update product in the database
    cursor.execute("""
        UPDATE products
        SET name=?, description=?, category=?, price=?, image=?
        WHERE product_id=?
    """, (name, description, category, price, final_image_name, item_id))

    conn.commit()
    cursor.close()
    conn.close()

    flash("Product updated successfully!", "success")
    return redirect('/admin/item-list')


ADMIN_UPLOAD_FOLDER = 'static/uploads/admin_profiles'
app.config['ADMIN_UPLOAD_FOLDER'] = ADMIN_UPLOAD_FOLDER



# =================================================================
# UPDATED PRODUCT LIST WITH SEARCH + CATEGORY FILTER
# =================================================================
@app.route('/admin/item-list')
def item_list():

    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    search = request.args.get('search', '')
    category_filter = request.args.get('category', '')

    conn = get_db_connection()
    cursor = conn.cursor()

    # 1️⃣ Fetch category list for dropdown
    cursor.execute("SELECT DISTINCT category FROM products")
    categories_rows = cursor.fetchall()
    categories = [row['category'] for row in categories_rows]  # sqlite3.Row already dict-like
    # 2️⃣ Build dynamic query based on filters
    query = "SELECT * FROM products WHERE 1=1"
    params = []

    if search:
        query += " AND name LIKE ?"
        params.append("%" + search + "%")

    if category_filter:
        query += " AND category = ?"
        params.append(category_filter)

    cursor.execute(query, params)
    products = cursor.fetchall()  # already dict-like

    cursor.close()
    conn.close()

    return render_template(
        "admin/item_list.html",
        products=products,
        categories=categories,
        search=search,
        selected_category=category_filter
    )



# =================================================================
# DELETE PRODUCT (DELETE DB ROW + DELETE IMAGE FILE)
# =================================================================
@app.route('/admin/delete-item/<int:item_id>')
def delete_item(item_id):

    if 'admin_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    # 1️⃣ Fetch product to get image name
    
    cursor.execute("SELECT image FROM products WHERE product_id=?", (item_id,))
    row = cursor.fetchone()

    if not row:
        flash("Product not found!", "danger")
        cursor.close()
        conn.close()
        return redirect('/admin/item-list')

    product = dict(row)
    image_name = product['image']

    # Delete image from folder
    image_path = os.path.join(app.config['UPLOAD_FOLDER'], image_name)
    if os.path.exists(image_path):
        os.remove(image_path)

    # 2️⃣ Delete product from DB
    cursor.execute("DELETE FROM products WHERE product_id=?", (item_id,))
    conn.commit()

    cursor.close()
    conn.close()

    flash("Product deleted successfully!", "success")
    return redirect('/admin/item-list')


# =================================================================
# ROUTE 15: SHOW ADMIN PROFILE DATA
# =================================================================
@app.route('/admin/profile', methods=['GET'])
def admin_profile():

    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    admin_id = session['admin_id']

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM admin WHERE admin_id = ?", (admin_id,))
    row = cursor.fetchone()

    cursor.close()
    conn.close()

    if row:
        admin = dict(row)  # Convert sqlite3.Row to dictionary
    else:
        flash("Admin not found!", "danger")
        return redirect('/admin-login')

    return render_template("admin/admin_profile.html", admin=admin)

    # if request.method == 'POST':
    #     name = request.form['name']
    #     email = request.form['email']
    #     password = request.form.get('password')
    #     file = request.files.get('profile_image')

    #     # Update without touching image
    #     cursor.execute(
    #         "UPDATE admin SET name=%s, email=%s WHERE id=%s",
    #         (name, email, admin_id)
    #     )

    #     # Update password if provided
    #     if password:
    #         cursor.execute(
    #             "UPDATE admin SET password=%s WHERE id=%s",
    #             (password, admin_id)
    #         )

    #     # Update image ONLY if new file uploaded
    #     if file and file.filename:
    #         filename = secure_filename(file.filename)
    #         file.save(os.path.join(app.config['ADMIN_UPLOAD_FOLDER'], filename))

    #         cursor.execute(
    #             "UPDATE admin SET profile_image=%s WHERE id=%s",
    #             (filename, admin_id)
    #         )

    #     conn.commit()
    #     flash("Updated successfully", "success")

    # cursor.execute("SELECT * FROM admin WHERE id=%s", (admin_id,))
    # admin = cursor.fetchone()

    # cursor.close()
    # conn.close()

    # return render_template('admin/admin_profile.html', admin=admin)


# =================================================================
# ROUTE 16: UPDATE ADMIN PROFILE (NAME, EMAIL, PASSWORD, IMAGE)
# =================================================================
@app.route('/admin/profile', methods=['POST'])
def admin_profile_update():

    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    admin_id = session['admin_id']

    # 1️⃣ Get form data
    name = request.form.get('name')
    email = request.form.get('email')
    new_password = request.form.get('password')
    new_image = request.files.get('profile_image')


    conn = get_db_connection()
    cursor = conn.cursor()

    # 2️⃣ Fetch old admin data
    cursor.execute("SELECT * FROM admin WHERE admin_id = ?", (admin_id,))
    row = cursor.fetchone()
    if not row:
        flash("Admin not found!", "danger")
        cursor.close()
        conn.close()
        return redirect('/admin-login')

    admin = dict(row)

    old_image_name = admin['profile_image']

    # 3️⃣ Update password only if entered
    if new_password:
        hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt())
    else:
        hashed_password = admin['password']  # keep old password

    # 4️⃣ Process new profile image if uploaded
    if new_image and new_image.filename != "":
        
        from werkzeug.utils import secure_filename
        new_filename = secure_filename(new_image.filename)

        # Save new image
        image_path = os.path.join(app.config['ADMIN_UPLOAD_FOLDER'], new_filename)
        new_image.save(image_path)

        # Delete old image
        if old_image_name:
            old_image_path = os.path.join(app.config['ADMIN_UPLOAD_FOLDER'], old_image_name)
            if os.path.exists(old_image_path):
                os.remove(old_image_path)

        final_image_name = new_filename
    else:
        final_image_name = old_image_name

    # 5️⃣ Update database
    cursor.execute("""
        UPDATE admin
        SET name=?, email=?, password=?, profile_image=?
        WHERE admin_id=?
    """, (name, email, hashed_password, final_image_name, admin_id))

    conn.commit()
    cursor.close()
    conn.close()

    # Update session name for UI consistency
    session['admin_name'] = name  
    session['admin_email'] = email

    flash("Profile updated successfully!", "success")
    return redirect('/admin/profile')

#=====================================================
#ROUTE: TO DELETE ADMIN PROFILE IMAGE
#======================================================

@app.route('/admin/delete-profile-image', methods=['POST'])
def delete_admin_profile_image():

    # Check admin login
    if 'admin_id' not in session:
        flash("Please login first", "danger")
        return redirect(url_for('admin_login'))

    admin_id = session['admin_id']

    conn = get_db_connection()
    cursor = conn.cursor()

    # Get current image
    cursor.execute(
        "SELECT profile_image FROM admin WHERE admin_id = ?",(admin_id,))
    row = cursor.fetchone()

    if row:
        admin = dict(row)  # Convert sqlite3.Row to dict
        if admin['profile_image']:
            image_path = os.path.join(
                app.root_path,
                'static',
                'uploads',
                'admin_profiles',
                admin['profile_image']
            )

        # Delete file if exists
        if os.path.exists(image_path):
            os.remove(image_path)

        # Remove from DB
        cursor.execute(
            "UPDATE admin SET profile_image = NULL WHERE admin_id = ?",(admin_id,))
        conn.commit()

        flash("Profile photo deleted successfully", "success")

    cursor.close()
    conn.close()

    return redirect(url_for('admin_profile'))


# ==========================================================
# ROUTE: FORGOT PASSWORD (SEND OTP)
# ==========================================================

@app.route('/admin/forgot-password', methods=['GET', 'POST'])
def admin_forgot_password():
    if request.method == 'POST':
        email = request.form['email'].strip()

        if not email:
            flash("Email is required.", "danger")
            return redirect('/admin/forgot-password')

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT admin_id FROM admin WHERE email = ?", (email,))
        row = cur.fetchone()

        if not row:
            flash("No account found with this email.", "danger")
            cur.close()
            conn.close()
            return redirect('/admin/forgot-password')

        user = dict(row)    
        # Generate secure token
        token = serializer.dumps(email, salt='reset-password')
        expiry = datetime.now() + timedelta(minutes=15)

        cur.execute(
            "UPDATE admin SET reset_token=?, token_expiry=? WHERE email=?",
            (token, expiry, email)
        )
        conn.commit()
        cur.close()
        conn.close()

        reset_link = url_for('admin_reset_password', token=token, _external=True)

        # Send Email
        msg = Message(
            subject="Password Reset Request",
            recipients=[email]
        )
        msg.body = f"""
Hello,

Click the link below to reset your password:
{reset_link}

This link will expire in 15 minutes.

If you did not request this, please ignore this email.
"""
        mail.send(msg)

        flash("Password reset link sent to your email.", "info")
        return redirect('/admin-login')

    return render_template('admin/admin_forgot_password.html')



# ==========================================================
# ROUTE: VERIFY OTP + RESET PASSWORD
# ==========================================================

@app.route('/admin/reset-password/<token>', methods=['GET', 'POST'])
def admin_reset_password(token):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute(
        "SELECT * FROM admin WHERE reset_token=? AND token_expiry > ?",
        (token,datetime.now())
    )
    row = cur.fetchone()

    if not row:
        flash("Invalid or expired reset link.", "danger")
        cur.close()
        conn.close()
        return redirect('/admin-login')
    user = dict(row)

    if request.method == 'POST':
        password = request.form['password']
        confirm = request.form['confirm_password']

        if not password or not confirm:
            flash("All fields required.", "danger")
            return redirect(request.url)

        if password != confirm:
            flash("Passwords do not match.", "danger")
            return redirect(request.url)

        # ✅ Fix: Hash with bcrypt to match login
        hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')


        cur.execute(
            "UPDATE admin SET password=?, reset_token=NULL, token_expiry=NULL WHERE admin_id=?",
            (hashed_pw, user['admin_id'])
        )
        conn.commit()
        cur.close()
        conn.close()

        flash("Password reset successful. Login now.", "success")
        return redirect('/admin-login')

    cur.close()
    conn.close()
    return render_template('admin/admin_reset_password.html', token=token)

# ================================================================
# ADMIN: VIEW ALL ORDERS
# ================================================================
@app.route('/admin/orders')
def admin_orders():

    if 'admin_id' not in session:
        flash("Please login as admin!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT o.order_id, o.user_id, o.amount, 
               o.payment_status, o.order_status, o.created_at,
               u.name AS username
        FROM orders o
        LEFT JOIN users u ON o.user_id = u.user_id
        ORDER BY o.created_at DESC
    """)

    rows = cursor.fetchall()
    orders = [dict(row) for row in rows]  # convert each row to dictionary

    cursor.close()
    conn.close()

    return render_template("admin/order_list.html", orders=orders)


# ================================================================
# ADMIN: VIEW ORDER DETAILS
# ================================================================
@app.route('/admin/order/<int:order_id>')
def admin_order_details(order_id):

    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM orders WHERE order_id=?", (order_id,))
    row = cursor.fetchone()
    if not row:
        flash("Order not found!", "danger")
        cursor.close()
        conn.close()
        return redirect('/admin/orders')
    order = dict(row)

    cursor.execute("SELECT * FROM order_items WHERE order_id=?", (order_id,))
    items_rows = cursor.fetchall()
    items = [dict(r) for r in items_rows]  # convert each item row to dictionary

    cursor.close()
    conn.close()

    return render_template("admin/order_details.html", order=order, items=items)



# ================================================================
# ADMIN: UPDATE ORDER STATUS
# ================================================================
@app.route("/admin/update-order-status/<int:order_id>", methods=['GET','POST'])
def update_order_status(order_id):
    if 'admin_id' not in session:
        flash("Please login!", "danger")
        return redirect('/admin-login')

    new_status = request.form.get('status')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("UPDATE orders SET order_status=? WHERE order_id=?",
                    (new_status, order_id))

    conn.commit()
    cursor.close()
    conn.close()

    flash("Order status updated successfully!", "success")
    return redirect(f"/admin/order/{order_id}")



#ROUTE 1: User Registration (GET + POST)
# =================================================================
# ROUTE: USER REGISTRATION
# =================================================================


# ROUTE 1: User Registration (GET + POST)
# =================================================================
# ROUTE: USER REGISTRATION
# =================================================================
# @app.route('/user-register', methods=['GET', 'POST'])
# def user_register():

#     if request.method == 'GET':
#         return render_template("user/user_register.html")

#     name = request.form['name']
#     email = request.form['email']
#     password = request.form['password']

#     # Check if user already exists
#     conn = get_db_connection()
#     cursor = conn.cursor()

#     cursor.execute("SELECT * FROM users WHERE email=?", (email,))
#     row = cursor.fetchone()

#     if row:
#       flash("Email already registered! Please login.", "danger")
 #       cursor.close()
 #       conn.close()
  #      return redirect('/user-register')


#     # Hash password
#     hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

#     # Insert new user
#     cursor.execute(
#         "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
#         (name, email, hashed_password)
#     )
#     conn.commit()

#     cursor.close()
#     conn.close()

#     flash("Registration successful! Please login.", "success")
#     return redirect('/user-login')




@app.route('/user-register', methods=['GET', 'POST'])
def user_register():

    if request.method == 'GET':
        return render_template("user/user_register.html")

    
    name = request.form.get('name')
    email = request.form.get('email')
    password = request.form.get('password')

    # ✅ Validate empty fields
    if not name or not email or not password:
        flash("All fields are required!", "danger")
        return redirect('/user-register')


    conn = get_db_connection()
    cursor = conn.cursor()

    # Check email exists
    # Check email exists
    cursor.execute("SELECT * FROM users WHERE email=?", (email,))
    if cursor.fetchone():
        flash("Email already registered!", "danger")
        cursor.close()
        conn.close()
        return redirect('/user-register')

# Insert new user (aligned with the if)
    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

    cursor.execute(
    "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
    (name, email, hashed_password.decode('utf-8'))
)
    conn.commit()
    cursor.close()
    conn.close()

    flash("Registration successful! Please login.", "success")
    return redirect('/user-login')





#================================================
#ROUTE2: VERIFY-OTP
#================================================

@app.route('/user-verify-otp', methods=['GET', 'POST'])
def user_verify_otp():

    if request.method == 'GET':
        return render_template("user/verify_otp.html")

    entered_otp = request.form['otp']
    password = request.form['password']
    confirm_password = request.form['confirm_password']

    # Check OTP
    # if entered_otp != session.get('otp'):
    # if str(entered_otp) != str(session.get('otp')):

    #     flash("Invalid OTP!", "danger")
    #     return redirect('/user-verify-otp')

    # # Check passwords
    # if password != confirm_password:
    #     flash("Passwords do not match!", "danger")
    #     return redirect('/user-verify-otp')
    
    
   
    session_otp = session.get('otp')
    if not session_otp:
        flash("Session expired. Please register again.", "danger")
        return redirect('/user-register')
    if str(entered_otp).strip() != str(session_otp).strip():
        flash("Invalid OTP!", "danger")
        return redirect('/user-verify-otp')



    temp_user = session.get('temp_user')

    if not temp_user:
        flash("Session expired. Please register again.", "danger")
        return redirect('/user-register')

    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO users 
        (first_name, last_name, username, email, password)
        VALUES (?, ?, ?, ?, ?)
    """, (
        temp_user['first_name'],
        temp_user['last_name'],
        temp_user['username'],
        temp_user['email'],
        hashed_password
    ))

    conn.commit()
    cursor.close()
    conn.close()

    # Clear session
    session.pop('temp_user', None)
    session.pop('otp', None)

    flash("Account created successfully! Please login.", "success")
    return redirect('/user-login')





# ROUTE 2: User Login (GET + POST)
# =================================================================
# ROUTE: USER LOGIN
# =================================================================
@app.route('/user-login', methods=['GET', 'POST'])
def user_login():

    if request.method == 'GET':
        return render_template("user/user_login.html")

    username = request.form['email']
    password = request.form['password']

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users WHERE email=?", (username,))
    row = cursor.fetchone()

    cursor.close()
    conn.close()

    if not row:
        flash("Email not found! Please register.", "danger")
        return redirect('/user-login')
    user = dict(row)  # Convert sqlite3.Row to dictionary

    # Verify password
    stored_password = user['password']
    if not stored_password or not bcrypt.checkpw(password.encode('utf-8'), stored_password.encode('utf-8')):
        flash("Incorrect password!", "danger")
        return redirect('/user-login')

    # Create user session
    session['user_id'] = user['user_id']
    session['user_name'] = user['name']
    session['user_email'] = user['email']

    # Initialize cart if not present to avoid template errors
    if 'cart' not in session:
        session['cart'] = {}

    flash("Login successful!", "success")
    return redirect('/user-dashboard')

#=====================================
#ROUTE USER FORGOT PASSWORD
#=====================================
@app.route('/user/forgot-password', methods=['GET', 'POST'])
def user_forgot_password():
    if request.method == 'POST':
        email = request.form['email'].strip()

        if not email:
            flash("Email is required.", "danger")
            return redirect('/user/forgot-password')

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT user_id FROM users WHERE email = ?", (email,))
        row = cur.fetchone()

        if not row:
            flash("No account found with this email.", "danger")
            cur.close()
            conn.close()
            return redirect('/user/forgot-password')

        # Generate secure token
        token = serializer.dumps(email, salt='reset-password')
        expiry = datetime.now() + timedelta(minutes=15)

        cur.execute(
            "UPDATE users SET reset_token=?, token_expiry=? WHERE email=?",
            (token, expiry, email)
        )
        conn.commit()
        cur.close()
        conn.close()

        reset_link = url_for('user_reset_password', token=token, _external=True)

        # Send Email
        msg = Message(
            subject="Password Reset Request",
            recipients=[email]
        )
        msg.body = f"""
Hello,

Click the link below to reset your password:
{reset_link}

This link will expire in 15 minutes.

If you did not request this, please ignore this email.
"""
        mail.send(msg)

        flash("Password reset link sent to your email.", "info")
        return redirect('/user-login')

    return render_template('user/forgot_password.html')

# ==========================================================
# ROUTE: VERIFY OTP + RESET PASSWORD
# ==========================================================

@app.route('/user/reset-password/<token>', methods=['GET', 'POST'])
def user_reset_password(token):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute(
        "SELECT * FROM users WHERE reset_token=? AND token_expiry > ?",
        (token, datetime.now())
    )
    row = cur.fetchone()

    if not row:
        flash("Invalid or expired reset link.", "danger")
        cur.close()
        conn.close()
        return redirect('/user-login')
    user = dict(row)  # Convert sqlite3.Row to dictionary

    if request.method == 'POST':
        password = request.form['password']
        confirm = request.form['confirm_password']

        if not password or not confirm:
            flash("All fields required.", "danger")
            return redirect(request.url)

        if password != confirm:
            flash("Passwords do not match.", "danger")
            return redirect(request.url)

        hashed_pw = bcrypt.hashpw(password.encode('utf-8'),bcrypt.gensalt()).decode('utf-8')


        cur.execute(
            "UPDATE users SET password=?, reset_token=NULL, token_expiry=NULL WHERE user_id=?",
            (hashed_pw, user['user_id'])
        )
        conn.commit()
        cur.close()
        conn.close()

        flash("Password reset successful. Login now.", "success")
        return redirect('/user-login')

    cur.close()
    conn.close()
    return render_template('user/user_reset_password.html', token=token)

#============================================
#ROUTE: USER DASHBOARD
#============================================


@app.route('/user-dashboard')
def user_dashboard():

    if 'user_id' not in session:
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM products")
    rows = cursor.fetchall()
    products = [dict(r) for r in rows]  # Convert each row to dict for template


    cursor.close()
    conn.close()

    return render_template(
        "user/user_products.html",
        products=products,
        user_name=session.get('user_name')
    )



# ROUTE 4: User Logout
# =================================================================
# ROUTE: USER LOGOUT
# =================================================================
@app.route('/user-logout')
def user_logout():
    
    session.pop('user_id', None)
    session.pop('user_name', None)
    session.pop('user_email', None)

    flash("Logged out successfully!", "success")
    return redirect('/user-login')


#=============================================
#ROUTE FOR USER PROFILE 
#=============================================

USER_UPLOAD_FOLDER = 'static/uploads/user_profiles'
app.config['USER_UPLOAD_FOLDER'] = USER_UPLOAD_FOLDER


@app.route('/user/profile', methods=['GET'])
def user_profile():

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    user_id = session['user_id']

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users WHERE user_id = ?", (user_id,))
    row = cursor.fetchone()

    cursor.close()
    conn.close()

    if not row:
        flash("User not found!", "danger")
        return redirect('/user-login')

    user = dict(row)  # Convert sqlite3.Row to dictionary

    return render_template("user/user_profile.html", user=user)

# =================================================================
# ROUTE 16: UPDATE USER PROFILE (NAME, EMAIL, PASSWORD, IMAGE)
# =================================================================
@app.route('/user/profile', methods=['POST'])
def user_profile_update():

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    user_id = session['user_id']

    # 1️⃣ Get form data
    name = request.form.get('name')
    email = request.form.get('email')
    new_password = request.form.get('password')
    new_image = request.files.get('profile_image')


    conn = get_db_connection()
    cursor = conn.cursor()

    # 2️⃣ Fetch old admin data
    cursor.execute("SELECT * FROM users WHERE user_id = ?", (user_id,))
    row = cursor.fetchone()
    if not row:
        flash("User not found!", "danger")
        cursor.close()
        conn.close()
        return redirect('/user/profile')
    user = dict(row)

    old_image_name = user['profile_image']

    # 3️⃣ Update password only if entered
    if new_password:
        hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    else:
        hashed_password = user['password']  # keep old password

    # 4️⃣ Process new profile image if uploaded
    if new_image and new_image.filename != "":
        
        from werkzeug.utils import secure_filename
        new_filename = secure_filename(new_image.filename)

        # Save new image
        image_path = os.path.join(app.config['USER_UPLOAD_FOLDER'], new_filename)
        new_image.save(image_path)

        # Delete old image
        if old_image_name:
            old_image_path = os.path.join(app.config['USER_UPLOAD_FOLDER'], old_image_name)
            if os.path.exists(old_image_path):
                os.remove(old_image_path)

        final_image_name = new_filename
    else:
        final_image_name = old_image_name

    # 5️⃣ Update database
    cursor.execute("""
        UPDATE users
        SET name=?, email=?, password=?, profile_image=?
        WHERE user_id=?
    """, (name, email, hashed_password, final_image_name, user_id))

    conn.commit()
    cursor.close()
    conn.close()

    # Update session name for UI consistency
    session['user_name'] = name  
    session['user_email'] = email

    flash("Profile updated successfully!", "success")
    return redirect('/user/profile')

#=====================================================
#ROUTE: TO DELETE USER PROFILE IMAGE
#======================================================

@app.route('/user/delete-profile-image', methods=['POST'])
def delete_user_profile_image():

    # Check admin login
    if 'user_id' not in session:
        flash("Please login first", "danger")
        return redirect(url_for('user_login'))

    user_id = session['user_id']

    conn = get_db_connection()
    cursor = conn.cursor()

    # Get current image
    cursor.execute(
        "SELECT profile_image FROM users WHERE user_id = ?",(user_id,))
    row = cursor.fetchone()

    if row:
        user = dict(row)
        if user['profile_image']:
            image_path = os.path.join(
                app.root_path,
                'static',
                'uploads',
                'user_profiles',
                user['profile_image']
            )

            # Delete file if exists
            if os.path.exists(image_path):
                os.remove(image_path)

            # Remove from DB
            cursor.execute(
                "UPDATE users SET profile_image = NULL WHERE user_id = ?",(user_id,))
            conn.commit()

            flash("Profile photo deleted successfully", "success")

    cursor.close()
    conn.close()

    return redirect(url_for('user_profile'))

# ROUTE 5: Display All Products for Users
# =================================================================
# ROUTE: USER PRODUCT LISTING (SEARCH + FILTER)
# =================================================================
@app.route('/user/products')
def user_products():

    # Optional: restrict only logged-in users
    if 'user_id' not in session:
        flash("Please login to view products!", "danger")
        return redirect('/user-login')

    search = request.args.get('search', '')
    category_filter = request.args.get('category', '')

    conn = get_db_connection()
    cursor = conn.cursor()

    # Fetch categories for filter dropdown
    cursor.execute("SELECT DISTINCT category FROM products")
    categories_rows = cursor.fetchall()
    categories = [dict(r) for r in categories_rows]


    # Build dynamic SQL
    query = "SELECT * FROM products WHERE 1=1"
    params = []

    if search:
        query += " AND name LIKE ?"
        params.append("%" + search + "%")

    if category_filter:
        query += " AND category = ?"
        params.append(category_filter)

    cursor.execute(query, params)
    product_rows = cursor.fetchall()
    products = [dict(r) for r in product_rows]

    cursor.close()
    conn.close()

    return render_template(
        "user/user_products.html",
        products=products,
        categories=categories
    )

# ROUTE 6: Single Product Details Page
# =================================================================
# ROUTE: USER PRODUCT DETAILS PAGE
# =================================================================
@app.route('/user/product/<int:product_id>')
def user_product_details(product_id):

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM products WHERE product_id = ?", (product_id,))
    row = cursor.fetchone()

    cursor.close()
    conn.close()

    if not row:
        flash("Product not found!", "danger")
        return redirect('/user/products')
    product = dict(row)

    return render_template("user/product_details.html", product=product)



# ROUTE 7: Add to Cart
# =================================================================
# ADD ITEM TO CART
# =================================================================
@app.route('/user/add-to-cart/<int:product_id>')
def add_to_cart(product_id):

    if 'user_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/user-login')

    # Create cart if doesn't exist
    if 'cart' not in session or not isinstance(session['cart'], dict):
        session['cart'] = {}

    cart = session['cart']

    # Get product
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM products WHERE product_id=?", (product_id,))
    row = cursor.fetchone()
    cursor.close()
    conn.close()

    if not row:
        flash("Product not found.", "danger")
        return redirect(request.referrer or '/user/products')
    
    product = dict(row)  # Convert SQLite row to dictionary
    pid = str(product_id)

    # If exists → increase quantity
    if pid in cart:
        cart[pid]['quantity'] += 1
    else:
        cart[pid] = {
            'name': product['name'],
            'price': float(product['price']),
            'image': product['image'],
            'quantity': 1
        }

    session['cart'] = cart

    flash("Item added to cart!", "success")
    return redirect(request.referrer or '/user/products')# ⭐ Return to same page



# ROUTE 8: View Cart Page
# =================================================================
# VIEW CART PAGE
# =================================================================
@app.route('/user/cart')
def view_cart():

    if 'user_id' not in session:
        flash("Please login first!", "danger")
        return redirect('/user-login')

    cart = session.get('cart', {})

    # Calculate total
    grand_total = sum(item['price'] * item['quantity'] for item in cart.values())

    return render_template("user/cart.html", cart=cart, grand_total=grand_total)

# ROUTE 9: Increase Quantity
# =================================================================
# INCREASE QUANTITY
# =================================================================
@app.route('/user/cart/increase/<pid>')
def increase_quantity(pid):

    cart = session.get('cart', {})

    if pid in cart:
        cart[pid]['quantity'] += 1

    session['cart'] = cart
    return redirect('/user/cart')

# ROUTE 4: Decrease Quantity
# =================================================================
# DECREASE QUANTITY
# =================================================================
@app.route('/user/cart/decrease/<pid>')
def decrease_quantity(pid):

    cart = session.get('cart', {})

    if pid in cart:
        cart[pid]['quantity'] -= 1

        # If quantity becomes 0 → remove item
        if cart[pid]['quantity'] <= 0:
            cart.pop(pid)

    session['cart'] = cart
    return redirect('/user/cart')

# ROUTE 5: Remove Item Completely
# =================================================================
# REMOVE ITEM
# =================================================================
@app.route('/user/cart/remove/<pid>')
def remove_from_cart(pid):

    cart = session.get('cart', {})

    if pid in cart:
        cart.pop(pid)

    session['cart'] = cart

    flash("Item removed!", "success")
    return redirect('/user/cart')


# =================================================================
# ROUTE: CREATE RAZORPAY ORDER
# =================================================================
@app.route('/user/pay')
def user_pay():

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    cart = session.get('cart', {})

    if not cart:
        flash("Your cart is empty!", "danger")
        return redirect('/user/products')

    # ✅ CLEAR old order session if page refreshed
    session.pop('razorpay_order_id', None)

    total_amount = sum(float(item['price']) * int(item['quantity']) for item in cart.values())
    total_amount = round(total_amount, 2)
    razorpay_amount = int(total_amount * 100)

    session['total_amount'] = total_amount

    try:
        razorpay_order = razorpay_client.order.create({
            "amount": razorpay_amount,
            "currency": "INR",
            "payment_capture": "1"
        })
    except Exception as e:
        app.logger.error("Razorpay order creation failed: %s", str(e))
        flash("Unable to initiate payment. Please try again.", "danger")
        return redirect('/user/cart')

    session['razorpay_order_id'] = razorpay_order['id']

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM addresses WHERE user_id = ?",
        (session['user_id'],)
    )
    address_rows = cursor.fetchall()
    addresses = [dict(r) for r in address_rows]
    cursor.close()
    conn.close()

    return render_template(
        "user/payment.html",
        amount=total_amount,
        key_id=config.RAZORPAY_KEY_ID,
        order_id=razorpay_order['id'],
        addresses=addresses
    )
# =================================================================
# PAYMENT SUCCESS PAGE
# =================================================================
@app.route('/user/payment-success')
def payment_success():

    if 'user_id' not in session:
        return redirect('/user-login')

    payment_id = request.args.get('payment_id')
    order_id = request.args.get('order_id')

    if not payment_id or not order_id:
        flash("Payment failed!", "danger")
        return redirect('/user/cart')

    # Clear cart after successful payment
    session.pop('cart', None)
    session.pop('razorpay_order_id', None)
    session.pop('total_amount', None)
    session.pop('selected_address_id', None)


    return render_template(
        "user/payment_success.html",
        payment_id=payment_id,
        order_id=order_id
    )


# ------------------------------
# Route: Verify Payment and Store Order
# ------------------------------
@app.route('/verify-payment', methods=['POST'])
def verify_payment():

        if 'user_id' not in session:
            flash("Please login to complete the payment.", "danger")
            return redirect('/user-login')

        razorpay_payment_id = request.form.get('razorpay_payment_id')
        razorpay_order_id = request.form.get('razorpay_order_id')
        razorpay_signature = request.form.get('razorpay_signature')

        if not razorpay_payment_id or not razorpay_order_id or not razorpay_signature:
            flash("Payment verification failed (missing data).", "danger")
            return redirect('/user/cart')
        
        # ✅ SECURITY FIX: verify order id matches session
        session_order_id = session.get('razorpay_order_id')

        if not session_order_id or str(session_order_id) != str(razorpay_order_id):
            flash("Order mismatch detected. Please try again.", "danger")
            return redirect('/user/cart')
        payload = {
            'razorpay_order_id': razorpay_order_id,
            'razorpay_payment_id': razorpay_payment_id,
            'razorpay_signature': razorpay_signature
        }

        try:
            razorpay_client.utility.verify_payment_signature(payload)
        except Exception as e:
            app.logger.error("Razorpay signature verification failed: %s", str(e))
            flash("Payment verification failed. Please contact support.", "danger")
            return redirect('/user/cart')

        user_id = session['user_id']
        cart = session.get('cart')

        if not cart:
            flash("Cart is empty. Cannot create order.", "danger")
            return redirect('/user/products')

        total_amount = session.get('total_amount')

        if not total_amount:
            flash("Session expired. Please try again.", "danger")
            return redirect('/user/cart')

        # ✅ round amount properly
        total_amount = round(float(total_amount), 2)

        # ✅ get selected address
        selected_address_id = session.get('selected_address_id')

        if not selected_address_id:
            flash("Please select a shipping address.", "danger")
            return redirect('/user/pay')
        selected_address_id = int(selected_address_id)

        conn = get_db_connection()
        cursor = conn.cursor()

        # ✅ CHECK IF ORDER ALREADY EXISTS
        cursor.execute(
            "SELECT order_id FROM orders WHERE razorpay_order_id = ?",
            (razorpay_order_id,)
        )
        existing_order = cursor.fetchone()

        if existing_order:
            flash("Order already processed.", "warning")
            cursor.close()
            conn.close()
            return redirect(url_for('order_success', order_db_id=existing_order[0]))



        try:
            # ✅ Store address_id in orders table
            cursor.execute("""
                INSERT INTO orders 
                (user_id, razorpay_order_id, razorpay_payment_id, amount, payment_status, address_id)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (user_id, razorpay_order_id, razorpay_payment_id,
                total_amount, 'paid', selected_address_id))

            order_db_id = cursor.lastrowid

            for pid_str, item in cart.items():
                

                cursor.execute("""
                    INSERT INTO order_items 
                    (order_id, product_id, product_name, quantity, price)
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    order_db_id,
                    int(pid_str),
                    item['name'],
                    int(item['quantity']),
                    float(item['price'])
                ))

            conn.commit()

            # ✅ clear all temporary session data
            session.pop('cart', None)
            session.pop('razorpay_order_id', None)
            session.pop('total_amount', None)
            session.pop('selected_address_id', None)

            
            return redirect(url_for('order_success', order_db_id=order_db_id))

        except Exception as e:
            conn.rollback()
            app.logger.error("Order storage failed: %s", str(e))
            flash("There was an error saving your order. Contact support.", "danger")
            # print("FULL ERROR:", e)
            # flash(str(e), "danger")
            return redirect('/user/cart')

        finally:
            cursor.close()
            conn.close()
#================================ 
# Route: Order Success Page
#================================
#Create a page to show order confirmation and order id:
@app.route('/user/order-success/<int:order_db_id>')
def order_success(order_db_id):

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM orders WHERE order_id=? AND user_id=?", (order_db_id, session['user_id']))
    row = cursor.fetchone()
    order = dict(row) if row else None

    if not order:
        cursor.close()
        conn.close()
        flash("Order not found.", "danger")
        return redirect('/user/products')
    
    # ✅ Fetch items only if order exists
    cursor.execute(
        "SELECT * FROM order_items WHERE order_id=?",
        (order_db_id,)
    )
    item_rows = cursor.fetchall()
    items = [dict(r) for r in item_rows]

    cursor.close()
    conn.close()

    return render_template("user/order_success.html", order=order, items=items)

#My Orders Page (List user's orders)
#Add a route to let users view past orders:
@app.route('/user/my-orders')
def my_orders():
    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC", (session['user_id'],))
    rows = cursor.fetchall()
    orders = [dict(r) for r in rows]

    cursor.close()
    conn.close()

    return render_template("user/my_orders.html", orders=orders)


# ----------------------------
# GENERATE INVOICE PDF
# ----------------------------
@app.route("/user/download-invoice/<int:order_id>")
def download_invoice(order_id):

    if 'user_id' not in session:
        flash("Please login!", "danger")
        return redirect('/user-login')

    # Fetch order
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM orders WHERE order_id=? AND user_id=?",
                   (order_id, session['user_id']))
    row = cursor.fetchone()
    order = dict(row) if row else None

    
    if not order:
        cursor.close()
        conn.close()
        flash("Order not found.", "danger")
        return redirect('/user/my-orders')
    
    # ✅ Fetch items only if order exists
    cursor.execute(
        "SELECT * FROM order_items WHERE order_id=?",
        (order_id,)
    )
    item_rows = cursor.fetchall()
    items = [dict(r) for r in item_rows]


    cursor.close()
    conn.close()


    # Render invoice HTML
    html = render_template("user/invoice.html", order=order, items=items)

    pdf = generate_pdf(html)
    if not pdf:
        flash("Error generating PDF", "danger")
        return redirect('/user/my-orders')

    # Prepare response
    response = make_response(pdf.getvalue())
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = f"attachment; filename=invoice_{order_id}.pdf"

    return response



@app.route('/user/add-address', methods=['GET','POST'])
def add_address():
    if 'user_id' not in session:
        return redirect('/user-login')

    fullname = request.form.get('fullname')
    mobile = request.form.get('mobile')
    address = request.form.get('address')
    city = request.form.get('city')
    pincode = request.form.get('pincode')

    if not all([fullname, mobile, address, city, pincode]):
        flash("All fields are required.", "danger")
        return redirect('/user/add-address-page')
    
    
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO addresses (user_id, fullname, mobile, address, city, pincode)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (session['user_id'], fullname, mobile, address, city, pincode))

    conn.commit()
    session['selected_address_id'] = cursor.lastrowid
    cursor.close()
    conn.close()
    

    return redirect('/user/pay')   # ✅ FIXED

@app.route('/user/select-address', methods=['POST'])
def select_address():

    if 'user_id' not in session:
        return redirect('/user-login')

    selected_address_id = request.form.get('address_id')

    if not selected_address_id:
        flash("Please select an address.", "danger")
        return redirect('/user/pay')

    session['selected_address_id'] = selected_address_id

    return redirect('/user/pay')  # ✅ FIXED ROUTE

@app.route('/user/add-address-page')
def add_address_page():
    if 'user_id' not in session:
        return redirect('/user-login')

    return render_template("user/add_address.html")

# =====================================
# ROUTE: EDIT ADDRESS
# =====================================
@app.route('/user/edit-address/<int:id>', methods=['GET', 'POST'])
def edit_address(id):

     # ✅ Login check (MISSING PART — now fixed)
    if 'user_id' not in session:
        return redirect('/user-login')

    user_id = session['user_id']
    conn = get_db_connection()
    cursor = conn.cursor()

    if request.method == 'POST':
        fullname = request.form['fullname']
        mobile = request.form['mobile']
        address_text = request.form['address']
        city = request.form['city']
        pincode = request.form['pincode']

        cursor.execute("""
            UPDATE addresses
            SET fullname=?, mobile=?, address=?, city=?, pincode=?
            WHERE id=? AND user_id=?
        """, (fullname, mobile, address_text, city, pincode, id, user_id))

        conn.commit()
        cursor.close()
        conn.close()
        return redirect('/user/pay')

    # GET method
    cursor.execute("SELECT * FROM addresses WHERE id=? AND user_id=?", (id, user_id))
    row = cursor.fetchone()
    address = dict(row) if row else None


    cursor.close()
    conn.close()

    if not address:
        return redirect('/user/pay')

    return render_template("user/edit_address.html", address=address)

# ROUTE: DELETE ADDRESS
# =====================================
@app.route('/user/delete-address/<int:address_id>', methods=['POST'])
def delete_address(address_id):

    if 'user_id' not in session:
        return redirect('/user-login')

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "DELETE FROM addresses WHERE id=? AND user_id=?",
        (address_id, session['user_id'])
    )

    conn.commit()
    cursor.close()
    conn.close()

    # ✅ Clear selected address if deleted
    if str(session.get('selected_address_id')) == str(address_id):
        session.pop('selected_address_id', None)

    flash("Address deleted successfully!", "success")
    return redirect('/user/pay')


# ------------------------- RUN APP ------------------------
if __name__ == '__main__':
    app.run(debug=True)