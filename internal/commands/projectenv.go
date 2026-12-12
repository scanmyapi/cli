package commands

import (
	"sort"
	"strings"

	"scanmyapi/cli/internal/project"
)

// useProjectEnv fills the variables scanmyapi.yml reads secrets from
// (secret_env, token_env, password_env) out of its env_file entries, so a run
// needs no exports. A variable already set in the environment wins, and only
// those names are filled: an env file cannot change the server, the key or
// anything else the CLI reads. It says which names came from a file, never a
// value.
func useProjectEnv(e *Env, file *project.Loaded) error {
	if file == nil || len(file.EnvFile) == 0 {
		return nil
	}
	values, missing, err := file.EnvFileValues()
	if err != nil {
		return err
	}
	for _, m := range missing {
		e.errorf("warning: env_file %s not found; its variables must come from the environment\n", m)
	}
	base := e.Getenv
	var filled []string
	for name, v := range values {
		// An empty NAME= line (init --env-file's skeleton) supplies nothing,
		// so it is not claimed as a source.
		if v != "" && base(name) == "" {
			filled = append(filled, name)
		}
	}
	if len(filled) == 0 {
		return nil
	}
	sort.Strings(filled)
	e.Getenv = func(name string) string {
		if v := base(name); v != "" {
			return v
		}
		return values[name]
	}
	e.errorf("from env_file: %s\n", strings.Join(filled, ", "))
	return nil
}

// projectNetworks is --docker-network when given, else scanmyapi.yml's
// docker_networks.
func projectNetworks(flag dockerNetworks, file *project.Loaded) dockerNetworks {
	if len(flag) > 0 || file == nil {
		return flag
	}
	return dockerNetworks(file.DockerNetworks)
}
