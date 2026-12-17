package main

import (
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
)

// deleteCmd deletes sandboxes by id, `@last`, or every sandbox with the given labels.
func deleteCmd(g globals, c *Client, args []string) error {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	var labels multi
	fs.Var(&labels, "label", "")
	ids, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(labels) > 0 {
		if len(ids) > 0 {
			return usageErr("delete takes ids or --label, not both")
		}
		q := url.Values{}
		for _, l := range labels {
			if !strings.Contains(l, "=") {
				return usageErr("expected --label KEY=VALUE, got " + l)
			}
			q.Add("label", strings.Replace(l, "=", ":", 1))
		}
		var v struct {
			Sandboxes []map[string]any `json:"sandboxes"`
		}
		if err := c.json("GET", "/v1/sandboxes", q, nil, &v); err != nil {
			return err
		}
		for _, s := range v.Sandboxes {
			if s["status"] != "deleted" {
				ids = append(ids, fmt.Sprint(s["id"]))
			}
		}
		if len(ids) == 0 {
			fmt.Fprintln(os.Stderr, "no sandboxes with those labels")
			return nil
		}
	}
	if len(ids) == 0 {
		return withFix(usageErr("delete needs an id"), "pass ids, @last, or --label K=V; `"+cliName+" ls` lists them")
	}
	var out []map[string]any
	for _, id := range ids {
		if id == "@last" {
			if id, _ = lastID(); id == "" {
				return usageErr("no sandbox was created from this terminal, so @last names nothing")
			}
		}
		var v map[string]any
		if err := c.json("DELETE", "/v1/sandboxes/"+id, nil, nil, &v); err != nil {
			return err
		}
		forgetLast(id)
		if g.json {
			out = append(out, v)
			continue
		}
		line := fmt.Sprint(id, " ", v["status"])
		if u, ok := v["usage"].(map[string]any); ok {
			line += fmt.Sprintf(" (%.0fs, %s)", toF(u["seconds"]), formatCost(toF(u["costUsd"])))
		}
		fmt.Println(line)
	}
	if g.json {
		if len(out) == 1 {
			printJSON(out[0])
		} else {
			printJSON(out)
		}
	}
	return nil
}

// snapshotCmd saves a sandbox's files as a named snapshot; the sandbox keeps running.
func snapshotCmd(g globals, c *Client, args []string) error {
	pos, _, err := parse(flag.NewFlagSet("snapshot", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	id, pos, err := takeID(pos)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("usage: " + cliName + " snapshot [id] NAME")
	}
	var v map[string]any
	if err := c.json("POST", "/v1/sandboxes/"+id+"/snapshot", nil, map[string]any{"name": pos[0]}, &v); err != nil {
		return err
	}
	if g.json {
		printJSON(v)
		return nil
	}
	fmt.Printf("snapshot %v saved from %s (%v, %s, %.1fs); start from it with `%s create --snapshot %v`\n",
		v["name"], id, v["size"], humanBytes(int64(toF(v["bytes"]))), toF(v["ms"])/1000, cliName, v["name"])
	return nil
}

func snapshotsCmd(g globals, c *Client, args []string) error {
	if len(args) == 0 {
		return usageErr("usage: " + cliName + " snapshots ls | rm NAME")
	}
	sub, pos := args[0], args[1:]
	switch sub {
	case "ls", "list":
		var v struct {
			Snapshots []map[string]any `json:"snapshots"`
		}
		if err := c.json("GET", "/v1/snapshots", nil, nil, &v); err != nil {
			return err
		}
		if g.listJSON() {
			printJSON(v.Snapshots)
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tSIZE\tBYTES\tFROM\tCREATED")
		for _, s := range v.Snapshots {
			fmt.Fprintf(tw, "%v\t%v\t%s\t%v\t%v\n", s["name"], s["size"], humanBytes(int64(toF(s["bytes"]))), s["sandboxId"], s["createdAt"])
		}
		return tw.Flush()
	case "rm", "delete":
		if len(pos) == 0 {
			return usageErr("usage: " + cliName + " snapshots rm NAME...")
		}
		for _, name := range pos {
			var v map[string]any
			if err := c.json("DELETE", "/v1/snapshots/"+url.PathEscape(name), nil, nil, &v); err != nil {
				return err
			}
			if g.json {
				printJSON(v)
			} else {
				fmt.Println(name, "deleted")
			}
		}
		return nil
	}
	return usageErr("usage: " + cliName + " snapshots ls | rm NAME")
}
