package cli

import (
	"fmt"
	"io"

	"github.com/minh-tg/specht/internal/client"
	"github.com/spf13/cobra"
)

func newProjectsCmd(d Deps, s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "projects",
		Short: "Manage projects",
	}
	cmd.AddCommand(newProjectsListCmd(d, s), newProjectsGetCmd(d, s), newProjectsCreateCmd(d, s), newProjectsUpdateCmd(d, s), newProjectsDeleteCmd(d))
	return cmd
}

func newProjectsListCmd(d Deps, s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all projects",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := d.NewClient()
			if err != nil {
				return err
			}
			projects, err := cl.ListProjects()
			if err != nil {
				return err
			}
			return emit(d, s, projects, func(w io.Writer) error {
				if len(projects) == 0 {
					_, err := fmt.Fprintln(w, "No projects found.")
					return err
				}
				for _, p := range projects {
					if _, err := fmt.Fprintf(w, "%s\t%s\t%s\n", p.Slug, p.Name, deref(p.Description)); err != nil {
						return err
					}
				}
				return nil
			})
		},
	}
}

func newProjectsGetCmd(d Deps, s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "get <slug>",
		Short: "Show one project",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := d.NewClient()
			if err != nil {
				return err
			}
			p, err := cl.GetProject(args[0])
			if err != nil {
				return err
			}
			return emit(d, s, p, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "Slug:       %s\nName:       %s\nDescription: %s\nDefault branch: %s\n",
					p.Slug, p.Name, deref(p.Description), deref(p.DefaultBranch))
				return err
			})
		},
	}
}

func newProjectsCreateCmd(d Deps, s *settings) *cobra.Command {
	var name, slug, description, defaultBranch string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a project (admin)",
		Long: "Create a project. The slug is its short name in URLs: 3 to 48 lowercase letters and digits, with single\n" +
			"hyphens between groups. --default-branch names the branch whose reports are the baseline for pull\n" +
			"requests; without it the project has none until a project admin sets one.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireFlag(name, "--name", "projects create"); err != nil {
				return err
			}
			if err := requireFlag(slug, "--slug", "projects create"); err != nil {
				return err
			}
			cl, err := d.NewClient()
			if err != nil {
				return err
			}
			p, err := cl.CreateProject(client.CreateProjectRequest{
				Name: name, Slug: slug, Description: description, DefaultBranch: defaultBranch,
			})
			if err != nil {
				return err
			}
			return emit(d, s, p, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "project %s (%s)\n", p.Slug, p.Name)
				return err
			})
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "project name")
	cmd.Flags().StringVar(&slug, "slug", "", "short name used in URLs")
	cmd.Flags().StringVar(&description, "description", "", "what the project is")
	cmd.Flags().StringVar(&defaultBranch, "default-branch", "", "branch whose reports are the baseline for pull requests, such as main")
	return cmd
}

func newProjectsUpdateCmd(d Deps, s *settings) *cobra.Command {
	var name, description, defaultBranch string
	cmd := &cobra.Command{
		Use:   "update <slug>",
		Short: "Rename a project or change its description or default branch (project admin)",
		Long: "Change a project's name, description or default branch. Give only what changes; --description \"\"\n" +
			"and --default-branch \"\" clear them.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var req client.UpdateProjectRequest
			if cmd.Flags().Changed("name") {
				req.Name = &name
			}
			if cmd.Flags().Changed("description") {
				req.Description = &description
			}
			if cmd.Flags().Changed("default-branch") {
				req.DefaultBranch = &defaultBranch
			}
			if req.Name == nil && req.Description == nil && req.DefaultBranch == nil {
				return fmt.Errorf("nothing to change: give --name, --description or --default-branch")
			}
			cl, err := d.NewClient()
			if err != nil {
				return err
			}
			p, err := cl.UpdateProject(args[0], req)
			if err != nil {
				return err
			}
			return emit(d, s, p, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "project %s (%s)\n", p.Slug, p.Name)
				return err
			})
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "new name")
	cmd.Flags().StringVar(&description, "description", "", "new description; empty clears it")
	cmd.Flags().StringVar(&defaultBranch, "default-branch", "", "new default branch; empty clears it")
	return cmd
}

func newProjectsDeleteCmd(d Deps) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "delete <slug>",
		Short: "Delete a project and everything under it (project admin)",
		Long: "Delete a project with its reports, findings, waivers, members and API keys. This cannot be undone,\n" +
			"so it needs --yes.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !yes {
				return fmt.Errorf("deleting project %s removes its reports, findings, waivers, members and keys for good: add --yes to confirm", args[0])
			}
			cl, err := d.NewClient()
			if err != nil {
				return err
			}
			p, err := cl.DeleteProject(args[0])
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(d.Out, "project %s deleted\n", p.Slug)
			return err
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "confirm the deletion")
	return cmd
}
