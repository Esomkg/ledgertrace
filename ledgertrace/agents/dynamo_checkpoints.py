"""AWS DynamoDB checkpoint store implementing the CheckpointStore protocol with optimistic locking."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from ledgertrace.agents.state import AuditState, utc_now_iso


class DynamoDbCheckpointStore:
    """Serverless DynamoDB checkpoint store ($0 idle under PAY_PER_REQUEST / Always Free tier)."""

    def __init__(
        self,
        table_name: str,
        *,
        region_name: str = "eu-north-1",
        client: Any | None = None,
    ) -> None:
        if not table_name or not table_name.strip():
            raise ValueError("DynamoDB table_name must be a non-empty string.")
        self.table_name = table_name.strip()
        self.region_name = region_name
        if client is not None:
            self._client = client
        else:
            import boto3

            self._client = boto3.client("dynamodb", region_name=region_name)

    def save(self, state: AuditState, *, expected_version: int | None = None) -> None:
        """Persist AuditState atomically, enforcing optimistic concurrency when expected_version is set."""
        now = utc_now_iso()
        next_version = (expected_version if expected_version is not None else state.version) + 1
        candidate = state.model_copy(update={"updated_at_utc": now, "version": next_version})
        payload = candidate.model_dump_json()

        item: dict[str, dict[str, str]] = {
            "run_id": {"S": candidate.run_id},
            "ein": {"S": candidate.ein},
            "status": {"S": candidate.status},
            "updated_at_utc": {"S": candidate.updated_at_utc},
            "version": {"N": str(candidate.version)},
            "state_json": {"S": payload},
        }
        if candidate.current_node is not None:
            item["current_node"] = {"S": candidate.current_node}

        kwargs: dict[str, Any] = {
            "TableName": self.table_name,
            "Item": item,
        }
        if expected_version is not None:
            kwargs["ConditionExpression"] = "attribute_exists(run_id) AND #ver = :expected"
            kwargs["ExpressionAttributeNames"] = {"#ver": "version"}
            kwargs["ExpressionAttributeValues"] = {":expected": {"N": str(expected_version)}}

        try:
            self._client.put_item(**kwargs)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "ConditionalCheckFailedException":
                raise ValueError(
                    f"Concurrent modification conflict on run '{candidate.run_id}' "
                    f"(expected version {expected_version})."
                ) from exc
            raise

        state.updated_at_utc = candidate.updated_at_utc
        state.version = candidate.version

    def load(self, run_id: str) -> AuditState | None:
        """Load the latest persisted AuditState for run_id, or None if not found."""
        response = self._client.get_item(
            TableName=self.table_name,
            Key={"run_id": {"S": run_id}},
            ConsistentRead=True,
        )
        item = response.get("Item")
        if not item or "state_json" not in item:
            return None
        return AuditState.model_validate_json(item["state_json"]["S"])

    def list_runs(self, *, limit: int = 50) -> list[AuditState]:
        """List recent audit runs sorted by updated_at_utc descending."""
        if limit <= 0:
            return []

        states: list[AuditState] = []
        last_evaluated_key: dict[str, Any] | None = None
        while True:
            kwargs: dict[str, Any] = {
                "TableName": self.table_name,
                "ProjectionExpression": "state_json",
            }
            if last_evaluated_key is not None:
                kwargs["ExclusiveStartKey"] = last_evaluated_key
            response = self._client.scan(**kwargs)
            for item in response.get("Items", []):
                raw = item.get("state_json", {}).get("S")
                if raw:
                    states.append(AuditState.model_validate_json(raw))
            last_evaluated_key = response.get("LastEvaluatedKey")
            if not last_evaluated_key:
                break

        states.sort(key=lambda s: s.updated_at_utc, reverse=True)
        return states[:limit]
