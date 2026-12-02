# Deployment

## Render
1. Push this folder to a Git repository.
2. Create a new Web Service and connect the repository.
3. Runtime: Python. Build command: `python -m py_compile server.py`. Start command: `python server.py`.
4. The service reads the assigned `PORT` environment variable and binds to `0.0.0.0`.
5. Set health check path to `/health`.
6. Add a custom domain and enable HTTPS before sharing publicly.

## Docker

`docker build -t memo-intel .`

`docker run --rm -p 8765:8765 -e PORT=8765 memo-intel`

Then open `http://localhost:8765`.

## Before launch
- Verify `/health` returns `{"status":"ok"...}`.
- Test all external lookups from the host network.
- Confirm API provider rate limits and terms.
- Add monitoring, abuse throttling and a privacy notice before public production use.
