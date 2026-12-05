ARG BASE_IMAGE
FROM ${BASE_IMAGE}

ARG PNPM_VERSION
# The optional machine CA arrives only as a BuildKit secret mount for this
# install step; it never enters an image layer or the build cache.
RUN --mount=type=secret,id=vuelta_machine_ca,required=false \
    test -n "${PNPM_VERSION}" \
    && if [ -s /run/secrets/vuelta_machine_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/vuelta_machine_ca; fi \
    && npm install --global --ignore-scripts --no-audit --no-fund "pnpm@${PNPM_VERSION}" \
    && pnpm --version | grep -Fx "${PNPM_VERSION}" \
    && groupadd --gid 10001 vuelta \
    && useradd --uid 10001 --gid 10001 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin vuelta

ENV npm_config_ignore_scripts=true \
    PNPM_CONFIG_IGNORE_SCRIPTS=true

ENTRYPOINT []
CMD ["pnpm", "--version"]
USER 10001:10001
