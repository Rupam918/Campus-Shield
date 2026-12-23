.PHONY: install frontend run dev test demo reset
install:        ## python + node deps
	pip install -r backend/requirements.txt && cd frontend && npm install
frontend:       ## build the UI (served by the backend on :8000)
	cd frontend && npm run build
run: frontend   ## single-process app on http://localhost:8000
	cd backend && python -m uvicorn app.main:app --port 8000
dev:            ## backend :8000 + vite :5173 (hot reload)
	cd backend && (python -m uvicorn app.main:app --reload --port 8000 &) ; cd frontend && npm run dev
test:
	cd backend && python -m pytest -q && cd ../frontend && npx vitest run
demo:           ## stream the Rahul story through the API
	python simulator/cli.py demo --api http://localhost:8000
reset:          ## wipe the demo DB + models (re-seeds on next start)
	rm -f backend/campusshield.db* && rm -rf backend/models
