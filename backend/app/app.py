from flask import Flask, jsonify, render_template, request

from security_check import ABOUT, GROUPS, InvalidURL, check_website_security

app = Flask(__name__)
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 3600


@app.after_request
def protect(response):
    """The same protection this tool looks for on other sites"""
    response.headers['Content-Security-Policy'] = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; " \
                                                  "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response


@app.get('/')
def index():
    return render_template('index.html', groups=GROUPS, about=ABOUT, total=sum(len(checks) for checks in ABOUT.values()))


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
    app.run(threaded=True)
