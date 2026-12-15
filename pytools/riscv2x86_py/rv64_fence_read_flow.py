"""Track conditional read dependencies in the audited RV64 caller prefix."""
from .program_machine_cfg import _key


class ReadFlow:
    def __init__(self):
        self.values = {}
        self.stack = {}

    def start_instruction(self):
        self.values = {key: value for key, value in self.values.items() if key[0] != "unique"}

    def dependencies(self, var):
        return sorted(self.values.get(_key(var), ()))

    def transfer(self, op, access=None):
        code = op["opcode"]
        args = op["inputs"]
        output = op["output"]
        dependencies = set()
        for arg in args:
            dependencies.update(self.dependencies(arg))
        if code == "STORE":
            address = access["address"]
            if address["kind"] != "caller-stack":
                self.stack.clear()
                return
            start = address["entryStackOffset"]
            end = start + access["widthBytes"]
            self.stack = {span: value for span, value in self.stack.items()
                          if span[1] <= start or end <= span[0]}
            self.stack[start, end] = set(self.dependencies(args[2]))
        if code == "LOAD":
            address = access["address"]
            dependencies.add(access["readEventId"])
            if address["kind"] == "caller-stack":
                start = address["entryStackOffset"]
                end = start + access["widthBytes"]
                for span, value in self.stack.items():
                    if start < span[1] and span[0] < end:
                        dependencies.update(value)
        if output and output["space"] in {"register", "unique"}:
            self.values[_key(output)] = dependencies

    def after_call(self, preserved):
        self.values = {key: value for key, value in self.values.items() if key in preserved}
        # Stack provenance across calls is conditional on preservation of
        # the corresponding bytes. The caller reports this obligation.
