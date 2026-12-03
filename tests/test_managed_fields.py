import pytest

from nebari_workflow_controller.app import validate
from nebari_workflow_controller.exceptions import (
    NebariWorkflowControllerUnsupportedException,
)
from nebari_workflow_controller.utils import get_keycloak_uid_username, sent_by_argo

CREATOR = "workflows.argoproj.io/creator"
CRON_WORKFLOW = "workflows.argoproj.io/cron-workflow"
RESUBMITTED = "workflows.argoproj.io/resubmitted-from-workflow"

SPARSE_FIELDS = [
    {"manager": "argo"},
    {"manager": "argo", "fieldsV1": {}},
    {"manager": "workflow-controller", "fieldsV1": {"f:status": {}}},
    {
        "manager": "workflow-controller",
        "fieldsV1": {"f:metadata": {"f:annotations": {}}},
    },
]


def managed_label(label=CREATOR, manager="argo"):
    return {
        "manager": manager,
        "fieldsV1": {"f:metadata": {"f:labels": {"f:" + label: {}}}},
    }


@pytest.fixture
def workflow():
    return {
        "kind": "Workflow",
        "metadata": {
            "name": "test-workflow",
            "labels": {CREATOR: "alice-id"},
            "managedFields": [managed_label()],
        },
        "spec": {
            "volumes": [
                {
                    "name": "home",
                    "persistentVolumeClaim": {"claimName": "jupyterhub-dev-share"},
                }
            ],
            "templates": [
                {
                    "name": "main",
                    "container": {
                        "image": "busybox",
                        "volumeMounts": [
                            {
                                "name": "home",
                                "mountPath": "/data",
                                "subPath": "home/alice",
                            }
                        ],
                    },
                }
            ],
        },
    }


@pytest.fixture
def external_clients(mocker):
    keycloak = mocker.Mock()
    keycloak.get_user.return_value = {"username": "alice"}
    keycloak.get_user_groups.return_value = []
    kubernetes = mocker.Mock()
    mocker.patch(
        "nebari_workflow_controller.utils.create_keycloak_admin", return_value=keycloak
    )
    mocker.patch(
        "nebari_workflow_controller.utils.config.incluster_config.load_incluster_config"
    )
    mocker.patch(
        "nebari_workflow_controller.utils.client.ApiClient", return_value=kubernetes
    )
    return keycloak, kubernetes


def admission_request(workflow):
    return {
        "apiVersion": "admission.k8s.io/v1",
        "request": {"uid": "test-request", "object": workflow},
    }


@pytest.mark.parametrize("label", [CREATOR, CRON_WORKFLOW, RESUBMITTED])
@pytest.mark.parametrize("manager", ["argo", "workflow-controller"])
@pytest.mark.parametrize("sparse_field", SPARSE_FIELDS)
def test_sent_by_argo_skips_entries_without_labels(
    workflow, sparse_field, manager, label
):
    workflow["metadata"]["managedFields"] = [
        sparse_field,
        managed_label(label, manager),
    ]

    assert sent_by_argo(workflow) == label


@pytest.mark.parametrize(
    "managed_fields",
    [None, [], [managed_label(manager="kubectl")]]
    + [[field] for field in SPARSE_FIELDS],
)
def test_validate_rejects_missing_label_ownership(
    workflow, external_clients, managed_fields
):
    keycloak, _ = external_clients
    if managed_fields is None:
        workflow["metadata"].pop("managedFields")
    else:
        workflow["metadata"]["managedFields"] = managed_fields

    response = validate(admission_request(workflow))["response"]

    assert response["allowed"] is False
    assert (
        "Only workflows submitted via Argo Workflows" in response["status"]["message"]
    )
    keycloak.get_user.assert_not_called()
    keycloak.get_user_groups.assert_not_called()


@pytest.mark.parametrize(
    "subpath, allowed", [("home/alice", True), ("home/bob", False)]
)
def test_validate_cron_workflow_checks_parent_user_mounts(
    workflow, external_clients, subpath, allowed
):
    keycloak, kubernetes = external_clients
    kubernetes.call_api.return_value = (
        {
            "kind": "CronWorkflow",
            "metadata": {
                "labels": {CREATOR: "alice-id"},
                "managedFields": [SPARSE_FIELDS[-1], managed_label()],
            },
        },
        200,
        {},
    )
    workflow["metadata"]["labels"] = {CRON_WORKFLOW: "parent-workflow"}
    workflow["metadata"]["managedFields"] = [
        managed_label(CRON_WORKFLOW, "workflow-controller")
    ]
    workflow["spec"]["templates"][0]["container"]["volumeMounts"][0][
        "subPath"
    ] = subpath

    response = validate(admission_request(workflow))["response"]

    assert response["allowed"] is allowed
    if not allowed:
        assert "disallowed subPath" in response["status"]["message"]
    keycloak.get_user.assert_called_once_with("alice-id")
    keycloak.get_user_groups.assert_called_once_with("alice-id")
    kubernetes.call_api.assert_called_once_with(
        "/apis/argoproj.io/v1alpha1/namespaces/dev/cronworkflows/parent-workflow",
        "GET",
        auth_settings=["BearerToken"],
        response_type="object",
    )


def test_resubmitted_workflow_remains_unsupported(workflow, external_clients):
    workflow["metadata"]["managedFields"] = [
        SPARSE_FIELDS[-1],
        managed_label(RESUBMITTED),
    ]

    with pytest.raises(
        NebariWorkflowControllerUnsupportedException,
        match="Resubmitting workflows is not supported",
    ):
        get_keycloak_uid_username(external_clients[0], workflow, external_clients[1])
