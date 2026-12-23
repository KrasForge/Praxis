"""A fake that delivers one file, for tests about work whose contract can fail."""

from praxis.executors.fake import FakeExecutor

DELIVERS = {"required_outputs": ["output"]}


class DeliveringExecutor(FakeExecutor):
    async def start(self, request):
        (request.workspace_path / "output").write_text("answer")
        return await super().start(request)
