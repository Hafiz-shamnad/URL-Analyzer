from flask import Flask, jsonify, render_template, request

from security_check import InvalidURL, check_website_security

app = Flask(__name__)


@app.get('/')
def index():
    return render_template('index.html')


@app.get('/api/check-security')
def check_security():
    url = request.args.get('url', '')
    if not url.strip():
        return jsonify({'error': 'Enter a web address'}), 400
    try:
        return jsonify(check_website_security(url))
    except InvalidURL as error:
        return jsonify({'error': str(error)}), 400


if __name__ == '__main__':
    app.run()
