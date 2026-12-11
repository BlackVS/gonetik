package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func groupCmd(cfgPath *string) *cobra.Command {
	group := &cobra.Command{Use: "group", Short: "Device groups (canary groups seed campaign wave 0)"}

	// byName resolves a group by unique name.
	byName := func(cmd *cobra.Command, name string) (*sqlite.Store, sqlite.DeviceGroup, error) {
		_, st, _, err := open(*cfgPath)
		if err != nil {
			return nil, sqlite.DeviceGroup{}, err
		}
		groups, err := st.ListGroups(cmd.Context())
		if err != nil {
			st.Close()
			return nil, sqlite.DeviceGroup{}, err
		}
		for _, g := range groups {
			if g.Name == name {
				return st, g, nil
			}
		}
		st.Close()
		return nil, sqlite.DeviceGroup{}, fmt.Errorf("group %q not found", name)
	}

	var canary bool
	create := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a device group",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			id, err := st.CreateGroup(cmd.Context(), args[0], canary)
			if err != nil {
				return err
			}
			audit(cmd.Context(), st, "group.create", 0, map[string]any{"id": id, "name": args[0], "canary": canary})
			fmt.Printf("group %d (%s) created\n", id, args[0])
			return nil
		},
	}
	create.Flags().BoolVar(&canary, "canary", false, "mark as a canary group (its members upgrade first in campaigns)")

	var delConfirm bool
	del := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a device group (devices themselves are untouched)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, g, err := byName(cmd, args[0])
			if err != nil {
				return err
			}
			defer st.Close()
			if !delConfirm {
				fmt.Printf("Group %q has %d member(s); deleting removes only the grouping. Re-run with --confirm.\n", g.Name, g.Members)
				return nil
			}
			if err := st.DeleteGroup(cmd.Context(), g.ID); err != nil {
				return err
			}
			audit(cmd.Context(), st, "group.delete", 0, map[string]any{"name": g.Name})
			fmt.Printf("group %s deleted\n", g.Name)
			return nil
		},
	}
	del.Flags().BoolVar(&delConfirm, "confirm", false, "actually delete the group")

	addMember := &cobra.Command{
		Use:   "add-member <group> <device...>",
		Short: "Add devices to a group",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, g, err := byName(cmd, args[0])
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			for _, name := range args[1:] {
				dev, err := st.DeviceByName(ctx, name)
				if err != nil {
					return fmt.Errorf("device %s: %w", name, err)
				}
				if err := st.AddGroupMember(ctx, g.ID, dev.ID); err != nil {
					return err
				}
				audit(ctx, st, "group.add-member", dev.ID, map[string]any{"group": g.Name})
				fmt.Printf("%s added to %s\n", dev.Name, g.Name)
			}
			return nil
		},
	}

	removeMember := &cobra.Command{
		Use:   "remove-member <group> <device...>",
		Short: "Remove devices from a group",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, g, err := byName(cmd, args[0])
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			for _, name := range args[1:] {
				dev, err := st.DeviceByName(ctx, name)
				if err != nil {
					return fmt.Errorf("device %s: %w", name, err)
				}
				removed, err := st.RemoveGroupMember(ctx, g.ID, dev.ID)
				if err != nil {
					return fmt.Errorf("%s: %w", dev.Name, err)
				}
				if !removed {
					// Not a member: note it and keep going — the other named
					// devices should still be removed.
					fmt.Printf("%s is not a member of %s (skipped)\n", dev.Name, g.Name)
					continue
				}
				audit(ctx, st, "group.remove-member", dev.ID, map[string]any{"group": g.Name})
				fmt.Printf("%s removed from %s\n", dev.Name, g.Name)
			}
			return nil
		},
	}

	list := &cobra.Command{
		Use:   "list",
		Short: "List device groups",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			groups, err := st.ListGroups(cmd.Context())
			if err != nil {
				return err
			}
			for _, g := range groups {
				mark := ""
				if g.IsCanary {
					mark = "  canary"
				}
				fmt.Printf("%-4d %-24s %3d member(s)%s\n", g.ID, g.Name, g.Members, mark)
			}
			return nil
		},
	}

	show := &cobra.Command{
		Use:   "show <name>",
		Short: "Show a group's members",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, g, err := byName(cmd, args[0])
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			ids, err := st.GroupDeviceIDs(ctx, g.ID)
			if err != nil {
				return err
			}
			fmt.Printf("group %s (canary=%t): %d member(s)\n", g.Name, g.IsCanary, len(ids))
			for id := range ids {
				dev, err := st.GetDevice(ctx, id)
				if err != nil {
					continue
				}
				fmt.Printf("  %-20s %s:%d  %s\n", dev.Name, dev.Address, dev.Port, dev.Status)
			}
			return nil
		},
	}

	group.AddCommand(create, del, addMember, removeMember, list, show)
	return group
}
