"""Dataset library routes for Workflow API."""

import secrets
from urllib.parse import unquote

from flask import jsonify, request

from workflow.dataset_normalizer import DatasetValidationError, normalize_dataset


def register_dataset_policy_routes(app, ctx) -> None:
    """Register dataset library routes."""

    nonce = ctx.nonce
    dataset_repo = ctx.dataset_repo
    fail = ctx.fail
    operator_authorized = ctx.operator_authorized

    def dataset_auth():
        if not operator_authorized():
            return fail("operator_authentication_required", 403)
        supplied = request.headers.get("X-SecAgent-Validation", "")
        if not secrets.compare_digest(supplied, nonce):
            return fail("validation_nonce_required", 403)
        return None

    @app.get("/api/testing/datasets")
    def list_datasets():
        denied = dataset_auth()
        if denied:
            return denied
        summaries = [s.model_dump(mode="json") for s in dataset_repo.list_datasets()]
        return jsonify(workflow_schema_version="1.0.0", datasets=summaries)

    @app.post("/api/testing/datasets/validate")
    def validate_dataset():
        denied = dataset_auth()
        if denied:
            return denied
        try:
            raw_data = request.get_data()
            filename = unquote(request.headers.get("X-Dataset-Filename", "dataset.json"))
            envelope = normalize_dataset(raw_data, filename=filename)
            return jsonify(workflow_schema_version="1.0.0", valid=True, dataset=envelope.model_dump(mode="json"))
        except DatasetValidationError as exc:
            return fail(exc.code, 400)
        except Exception:
            return fail("invalid_dataset", 400)

    @app.post("/api/testing/datasets/import")
    def import_dataset():
        denied = dataset_auth()
        if denied:
            return denied
        try:
            raw_data = request.get_data()
            filename = unquote(request.headers.get("X-Dataset-Filename", "dataset.json"))
            envelope = normalize_dataset(raw_data, filename=filename)
            saved, created = dataset_repo.save_dataset(envelope)
            return (
                jsonify(workflow_schema_version="1.0.0", dataset=saved.model_dump(mode="json"), created=created),
                (201 if created else 200),
            )
        except DatasetValidationError as exc:
            return fail(exc.code, 400)
        except Exception:
            return fail("import_failed", 500)

    @app.get("/api/testing/datasets/<dataset_id>")
    def get_dataset(dataset_id):
        denied = dataset_auth()
        if denied:
            return denied
        envelope = dataset_repo.get_dataset(dataset_id)
        if envelope is None:
            return fail("dataset_not_found", 404)
        return jsonify(workflow_schema_version="1.0.0", dataset=envelope.model_dump(mode="json"))
