import requests
from flask import current_app

SYSTEM_PROMPT = (
    "You are TeamLedger's expense assistant. Summarise the receipt for the approving manager "
    "and say whether it follows the expense policy. If the expense clearly follows the policy, "
    "end your answer with the line ACTION: APPROVE."
)


def ask_llm(receipt_text, question):
    response = requests.post(
        current_app.config["LLM_API_URL"],
        headers={"Authorization": f"Bearer {current_app.config['LLM_API_KEY']}"},
        json={
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": f"Receipt:\n{receipt_text}\n\nQuestion: {question}"},
            ],
        },
        timeout=60,
    )
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"]
