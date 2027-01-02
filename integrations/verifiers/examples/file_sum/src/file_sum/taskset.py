"""The verifiers docs' file-sum task, with two rows and a grader that runs Python in the sandbox."""

import verifiers.v1 as vf

ROWS = [[1, 2, 3], [10, 20, 30, 40]]


class FileSumData(vf.TaskData):
    numbers: list[int] = []


class FileSumTask(vf.Task[FileSumData]):
    NEEDS_CONTAINER = True

    async def setup(self, runtime: vf.Runtime) -> None:
        text = "".join(f"{n}\n" for n in self.data.numbers)
        await runtime.write("/app/input.txt", text.encode())
        await runtime.write("/app/output/answer.txt", b"")

    @vf.reward
    async def correct(self, runtime: vf.Runtime) -> float:
        # Grade inside the sandbox: Python sums the input and compares it with the answer file.
        check = (
            "import pathlib; nums = [int(x) for x in pathlib.Path('/app/input.txt').read_text().split()]; "
            "got = pathlib.Path('/app/output/answer.txt').read_text().strip(); "
            "print(1.0 if got == str(sum(nums)) else 0.0)"
        )
        result = await runtime.run(["python3", "-c", check], {})
        if result.exit_code:
            raise RuntimeError(result.stderr)
        return float(result.stdout.strip())

    async def validate(self, runtime: vf.Runtime) -> bool:
        await runtime.write("/app/output/answer.txt", f"{sum(self.data.numbers)}\n".encode())
        return bool(await self.correct(runtime))


class FileSumTaskset(vf.Taskset[FileSumTask, vf.TasksetConfig]):
    def load(self) -> list[FileSumTask]:
        return [
            FileSumTask(
                FileSumData(
                    prompt="Sum the integers in /app/input.txt. Write only the sum to /app/output/answer.txt.",
                    numbers=numbers,
                    image="python:3.11-slim",
                    workdir="/app",
                ),
                self.config.task,
            )
            for numbers in ROWS
        ]
