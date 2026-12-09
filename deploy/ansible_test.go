package deploy_test

// Checks on the Ansible role in deploy/ansible. There is no Ansible here (nor
// a fleet to run it against), so the checks are structural: every file
// parses as YAML, the tasks use only modules we mean to depend on, the
// variables the role needs are asserted before it touches a host and are
// documented, and the enrolment code is only ever handled by tasks that keep
// it out of Ansible's output.

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const ansibleRole = "ansible/roles/dssone_agent"

// ansibleRequired are the variables a play must set. The role's first task
// asserts them; the README's table documents them.
var ansibleRequired = []string{"dssone_enrolment_code", "dssone_package_url", "dssone_package_src"}

func readYAML(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s is not valid YAML: %v", path, err)
	}
}

func TestAnsibleFilesAreValidYAML(t *testing.T) {
	var files []string
	err := filepath.WalkDir("ansible", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yml.example") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ansible/site.yml", ansibleRole + "/tasks/main.yml", ansibleRole + "/defaults/main.yml", ansibleRole + "/meta/main.yml"} {
		if !slices.Contains(files, want) {
			t.Errorf("%s is missing", want)
		}
	}
	for _, f := range files {
		var v any
		readYAML(t, f, &v)
		if v == nil {
			t.Errorf("%s is empty", f)
		}
	}
}

type ansibleTask map[string]any

func loadRoleTasks(t *testing.T) []ansibleTask {
	t.Helper()
	var tasks []ansibleTask
	readYAML(t, ansibleRole+"/tasks/main.yml", &tasks)
	if len(tasks) == 0 {
		t.Fatal("the role has no tasks")
	}
	return tasks
}

// module is the task's module key (everything that is not a task keyword).
func (a ansibleTask) module() string {
	keywords := map[string]bool{"name": true, "when": true, "register": true, "no_log": true,
		"changed_when": true, "failed_when": true, "environment": true, "check_mode": true,
		"become": true, "tags": true, "loop": true}
	for k := range a {
		if !keywords[k] {
			return k
		}
	}
	return ""
}

func (a ansibleTask) text(t *testing.T) string {
	b, err := yaml.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAnsibleRoleTasks(t *testing.T) {
	tasks := loadRoleTasks(t)
	allowed := map[string]bool{
		"ansible.builtin.assert": true, "ansible.builtin.set_fact": true, "ansible.builtin.command": true,
		"ansible.builtin.file": true, "ansible.builtin.template": true, "ansible.builtin.copy": true,
		"ansible.builtin.get_url": true, "ansible.builtin.apt": true, "ansible.builtin.dnf": true,
		"ansible.builtin.systemd": true,
	}
	for i, task := range tasks {
		name, _ := task["name"].(string)
		if name == "" {
			t.Errorf("task %d has no name", i)
		}
		m := task.module()
		if !allowed[m] {
			t.Errorf("task %q uses module %q; only ansible.builtin modules the README covers are expected", name, m)
		}
		// Any task that reads the code must keep it out of the output.
		if strings.Contains(task.text(t), "dssone_enrolment_code") && task["no_log"] != true {
			t.Errorf("task %q handles dssone_enrolment_code without no_log: true", name)
		}
		// The code must never be put on a command line (ps shows it).
		if m == "ansible.builtin.command" {
			if args := asMap(task[m]); strings.Contains(fmtAny(args["argv"]), "dssone_enrolment_code") {
				t.Errorf("task %q passes the enrolment code as an argument", name)
			}
		}
	}

	// The first task asserts every required variable, so a play missing one
	// stops before it changes anything.
	first := tasks[0]
	if first.module() != "ansible.builtin.assert" {
		t.Fatalf("the first task is %q, want the variable assert", first.module())
	}
	assertText := first.text(t)
	for _, v := range ansibleRequired {
		if !strings.Contains(assertText, v) {
			t.Errorf("the first task does not check %s", v)
		}
	}

	// The env file is written root-only (the postinstall ignores anything
	// else) and only while the machine is not enrolled (idempotence).
	var sawEnv, sawStatusCheck, sawRemove bool
	for _, task := range tasks {
		body := asMap(task[task.module()])
		switch task.module() {
		case "ansible.builtin.template":
			if body["dest"] == "/etc/dssone/agent.env" {
				sawEnv = true
				if body["mode"] != "0600" || body["owner"] != "root" {
					t.Errorf("agent.env is written with owner %v mode %v, want root 0600", body["owner"], body["mode"])
				}
				if !strings.Contains(fmtAny(task["when"]), "dssone_needs_enrol") {
					t.Error("agent.env is written even on an enrolled machine; a second run would not be idempotent")
				}
			}
		case "ansible.builtin.command":
			if strings.Contains(asString(task["failed_when"]), "'device_id:' not in") {
				sawStatusCheck = true
			}
		case "ansible.builtin.file":
			if body["path"] == "/etc/dssone/agent.env" && body["state"] == "absent" {
				sawRemove = true
			}
		}
	}
	if !sawEnv || !sawStatusCheck || !sawRemove {
		t.Errorf("writes env %v, fails on missing device_id %v, removes env %v; want all three", sawEnv, sawStatusCheck, sawRemove)
	}
}

// asMap reads a nested YAML mapping, which decodes as the parent's map type.
func asMap(v any) map[string]any {
	switch m := v.(type) {
	case ansibleTask:
		return m
	case map[string]any:
		return m
	}
	return map[string]any{}
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func fmtAny(v any) string {
	b, _ := yaml.Marshal(v)
	return string(b)
}

// Every variable the role uses has a default (so an unset optional one is
// not an undefined-variable error) and every required one is in the README.
func TestAnsibleVariablesAreDefaultedAndDocumented(t *testing.T) {
	var defaults map[string]any
	readYAML(t, ansibleRole+"/defaults/main.yml", &defaults)
	for _, v := range ansibleRequired {
		if val, ok := defaults[v]; !ok || val != "" {
			t.Errorf("defaults/main.yml: %s should default to empty (required, with no safe default), got %v", v, val)
		}
	}

	var used []string
	re := regexp.MustCompile(`\bdssone_[a-z_]+\b`)
	for _, f := range []string{ansibleRole + "/tasks/main.yml", ansibleRole + "/templates/agent.env.j2"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		used = append(used, re.FindAllString(string(raw), -1)...)
	}
	// Facts the role sets itself, and names that are not variables.
	internal := map[string]bool{"dssone_pkg_ext": true, "dssone_pkg_arch": true, "dssone_pkg_name": true,
		"dssone_needs_enrol": true, "dssone_status": true, "dssone_status_before": true,
		"dssone_status_after_pkg": true, "dssone_pkg_install_deb": true, "dssone_pkg_install_rpm": true,
		"dssone_linux": true, "dssone_agent": true}
	readme, err := os.ReadFile("ansible/README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range used {
		if internal[v] {
			continue
		}
		if _, ok := defaults[v]; !ok {
			t.Errorf("the role uses %s but defaults/main.yml does not define it", v)
		}
		if v != "dssone_stage_dir" && !strings.Contains(string(readme), "`"+v+"`") {
			t.Errorf("README.md does not document %s", v)
		}
	}

	// The example group_vars sets every required variable.
	var example map[string]any
	readYAML(t, "ansible/group_vars/dssone_linux.yml.example", &example)
	if example["dssone_enrolment_code"] == nil || (example["dssone_package_src"] == nil && example["dssone_package_url"] == nil) {
		t.Error("the example group_vars does not set the required variables")
	}

	// The env file uses the names the postinstall reads.
	tmpl, err := os.ReadFile(ansibleRole + "/templates/agent.env.j2")
	if err != nil {
		t.Fatal(err)
	}
	post, err := os.ReadFile("unix/postinstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(?m)^([A-Z_]+)=`).FindAllStringSubmatch(string(tmpl), -1) {
		if !strings.Contains(string(post), "\n            "+m[1]+") ") {
			t.Errorf("agent.env.j2 writes %s, which deploy/unix/postinstall.sh does not read", m[1])
		}
	}

	// The playbook applies the role.
	var play []map[string]any
	readYAML(t, "ansible/site.yml", &play)
	if len(play) != 1 || !strings.Contains(fmtAny(play[0]["roles"]), "dssone_agent") || play[0]["become"] != true {
		t.Error("site.yml should be one play that applies dssone_agent with become: true")
	}
}
