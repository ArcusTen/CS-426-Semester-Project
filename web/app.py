from flask import Flask, request, jsonify, render_template
import time, uuid
import hashlib
app = Flask(__name__, template_folder='templates')

TOTAL_SEATS = 20
available_tickets = 1

purchases = {}

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/seats', methods=['GET'])
def seats():
    return jsonify(available=available_tickets, total=TOTAL_SEATS)

@app.route('/acquire', methods=['GET'])
def acquire():
    global available_tickets
    user = request.args.get('user')
    if not user:
        return "Missing user", 400

    # all tickets are sold out
    if available_tickets < 1:
        return jsonify(status="sold_out")

    hashlib.pbkdf2_hmac(
        'sha256',
        user.encode('utf-8'),
        b'galactic-shuttle',
        100_000
    )

    available_tickets -= 1
    ticket_id = uuid.uuid4().hex
    purchases.setdefault(user, []).append(ticket_id)
    return jsonify(status="ok", ticket=ticket_id)

@app.route('/cashback', methods=['GET'])
def cashback():
    user = request.args.get('user')
    if not user:
        return "Missing user", 400
    count = len(purchases.get(user, []))
    eligible = count >= 4
    rate = 0.5 if eligible else 0.0
    return jsonify(eligible=eligible, cashbackRate=rate, tickets=count)

if __name__ == '__main__':
    print("Starting server on http://localhost:1337 or http://me.aucssociety.com:1337")
    app.run(host='0.0.0.0', port=5000, threaded=True)