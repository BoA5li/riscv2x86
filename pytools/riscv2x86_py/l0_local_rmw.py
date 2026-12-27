"""Closed executable build profile shared by evaluation and independent L0 replay."""

SCHEMA = 'riscv2x86.auto-l0-runner.v3'
PROFILE = 'local-rmw-o2-v1'
OPT = '-O2'
SOURCE_FLAGS = ('-std=gnu11', OPT, '-Wall', '-Wextra', '-march=rv64gc', '-mabi=lp64d')
TARGET_FLAGS = ('-Wall', '-Wextra', '-fno-lto')
LINK_FLAGS = ('-fno-lto',)


def configure(request):
    config = request['runtimeRegistryTemplate']['validators']['L0']['config']
    source, target = request['sourceBuild'], request['targetBuild']
    if (config['linkKind'] != 'executable' or source['artifactKind'] != 'object'
            or target['artifactKind'] != 'executable'):
        raise ValueError('L3_LOCAL_RMW_MAIN_BUILD_REQUIRED')
    config.update(schemaVersion=SCHEMA, buildProfile=PROFILE)
    source['command'] = ['riscv64-linux-gnu-gcc', *SOURCE_FLAGS, '-Werror',
                         '-c', '${SOURCE_PATH}', '-o', '${OUTPUT}']
    target['command'].append('--local-rmw-o2')


def reference_options():
    return dict(source_flags_override=SOURCE_FLAGS, target_flags_override=TARGET_FLAGS,
                target_link_flags_override=LINK_FLAGS, canonical_optimization=OPT)
