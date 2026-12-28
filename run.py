from app import create_app

app = create_app()

if __name__ == '__main__':
    print('Helpdesk database:', app.config['DATABASE_PATH'], flush=True)
    app.run(host='127.0.0.1', port=5000, debug=app.config.get('DEBUG', False), use_reloader=False)
