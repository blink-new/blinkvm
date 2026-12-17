"""An Inspect eval whose samples run in BlinkVM sandboxes. No model is called: the solver runs Python in the sandbox.

    pip install inspect-blinkvm
    export BLINK_SANDBOX_API_KEY=odr_...   # https://app.blinkvm.dev
    inspect eval eval_task.py@arithmetic --model mockllm/model
    inspect eval eval_task.py@arithmetic_dockerfile --model mockllm/model

The second task builds a BlinkVM template from docker/Dockerfile on its first run and reuses it afterwards.
"""

from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.scorer import CORRECT, INCORRECT, Score, Target, accuracy, scorer
from inspect_ai.solver import Generate, TaskState, solver
from inspect_ai.util import sandbox

PAIRS = [(2, 3), (40, 2), (7, 8)]
SAMPLES = [Sample(id=f"s{i}", input=f"{a}+{b}", target=str(a + b)) for i, (a, b) in enumerate(PAIRS)]


@solver
def compute_in_sandbox():
    async def solve(state: TaskState, generate: Generate) -> TaskState:
        await sandbox().write_file("expr.txt", state.input_text)
        expr = await sandbox().read_file("expr.txt")
        result = await sandbox().exec(["python3", "-c", "import sys; print(eval(sys.stdin.read()))"], input=expr)
        state.output.completion = result.stdout.strip()
        return state

    return solve


@scorer(metrics=[accuracy()])
def exact():
    async def score(state: TaskState, target: Target) -> Score:
        answer = state.output.completion
        return Score(value=CORRECT if answer == target.text else INCORRECT, answer=answer)

    return score


@task
def arithmetic():
    return Task(dataset=SAMPLES, solver=compute_in_sandbox(), scorer=exact(), sandbox="blinkvm")


@task
def arithmetic_dockerfile():
    return Task(dataset=SAMPLES, solver=compute_in_sandbox(), scorer=exact(), sandbox=("blinkvm", "docker/Dockerfile"))
