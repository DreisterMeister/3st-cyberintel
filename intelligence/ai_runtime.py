"""AI-only cooperative deadline, independent of the collector ContextVar."""
import requests

if __package__:
    from . import api_retry
    from .runtime_budget import RuntimeBudget, BudgetExhausted
else:
    import api_retry
    from runtime_budget import RuntimeBudget, BudgetExhausted

AI_SECONDS = 240


def post_with_budget(url, *, post, budget, **kwargs):
    for attempt in range(1, api_retry.MAX_ATTEMPTS + 1):
        # Reserve one finite connect/read attempt. No retry starts without it.
        budget.check(40)
        response = None
        returned = False
        try:
            response = post(url, timeout=(10, 30), **kwargs)
            budget.check()
            if response.status_code not in api_retry.RETRYABLE_STATUS_CODES or attempt == api_retry.MAX_ATTEMPTS:
                returned = True
                return response
            retry_after = api_retry.parse_retry_after(response.headers.get("Retry-After"))
            if retry_after is not None and retry_after > api_retry.MAX_DELAY:
                returned = True
                return response
            delay = api_retry.calculate_delay(attempt, retry_after)
        except requests.exceptions.SSLError:
            raise
        except (requests.ConnectionError, requests.Timeout):
            if attempt == api_retry.MAX_ATTEMPTS:
                raise
            delay = api_retry.calculate_delay(attempt)
        finally:
            # A returned response is owned/closed by the caller. On exhaustion
            # after headers, close here as well (including the final attempt).
            if response is not None and not returned:
                response.close()
        budget.check(delay + 40)
        api_retry.time.sleep(delay)
        budget.check(40)
    raise BudgetExhausted("AI runtime budget exhausted")
