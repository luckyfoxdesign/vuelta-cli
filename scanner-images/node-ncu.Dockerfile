ARG BASE_IMAGE
FROM ${BASE_IMAGE}

ARG NPM_VERSION
ARG NCU_VERSION
ENV NO_UPDATE_NOTIFIER=1
# The optional machine CA arrives only as a BuildKit secret mount for this
# install step; it never enters an image layer or the build cache.
RUN --mount=type=secret,id=vuelta_machine_ca,required=false \
    test -n "${NPM_VERSION}" \
    && test -n "${NCU_VERSION}" \
    && if [ -s /run/secrets/vuelta_machine_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/vuelta_machine_ca; fi \
    && npm install --global --ignore-scripts --no-audit --no-fund "npm@${NPM_VERSION}" "npm-check-updates@${NCU_VERSION}" \
    && npm --version | grep -Fx "${NPM_VERSION}" \
    && ncu --version | grep -Fx "${NCU_VERSION}" \
    && groupadd --gid 10001 vuelta \
    && useradd --uid 10001 --gid 10001 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin vuelta

ENTRYPOINT []
CMD ["ncu", "--version"]
USER 10001:10001
