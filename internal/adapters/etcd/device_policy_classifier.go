package etcd

import (
	"encoding/json"
	"net/netip"
	"slices"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func resolveDevicePolicyNativeClassifier(binding compiler.DevicePolicyBinding, template domain.CompilationInputs) (compiler.DevicePolicyBinding, error) {
	var empty compiler.DevicePolicyBinding
	source := binding.Version.Intent.Management.Interface.Source.Kind
	switch source {
	case domain.InventoryLinuxNetlink:
		var native compiler.LinuxDevicePolicyCapabilities
		if json.Unmarshal(template.Capabilities.Content, &native) != nil ||
			native.SchemaVersion != compiler.LinuxDevicePolicyCapabilitiesSchema &&
				native.SchemaVersion != compiler.LinuxDevicePolicySelectorCapabilitiesSchema {
			return empty, domain.ErrRoleBindingFacts
		}
		for _, host := range binding.Sources {
			if !slices.ContainsFunc(native.Model.Sources, func(s domain.LinuxForwardBlock) bool {
				return s.Interface == binding.NativeDevice && s.Source == host
			}) {
				return empty, domain.ErrRoleBindingFacts
			}
		}
		return binding, nil
	case domain.InventoryOPNsenseConfigd:
		key, valid := nativeConfigKey(binding.NativeInterfaceKey, "interfaces/")
		if !valid {
			return empty, domain.ErrRoleBindingFacts
		}
		binding.NativeInterfaceKey = key
		return binding, nil
	case domain.InventoryOpenWrtNetifd:
		var native compiler.OpenWrtPolicyCapabilities
		if json.Unmarshal(template.Capabilities.Content, &native) != nil || native.SchemaVersion != compiler.OpenWrtPolicyCapabilitiesSchema ||
			!compiler.ValidOpenWrtPolicyPreparation(native.Preparation) {
			return empty, domain.ErrRoleBindingFacts
		}
		key, valid := nativeConfigKey(binding.NativeInterfaceKey, "network/")
		if !valid || key != binding.NativeDevice {
			return empty, domain.ErrRoleBindingFacts
		}
		device := ""
		for _, source := range binding.Sources {
			var actual string
			for _, registered := range native.Model.Sources {
				if registered.Source != source || !openWrtTemplateDeclaresIngress(native.TemplateRouteLeases(), registered.Interface, key, source.Addr()) {
					continue
				}
				if actual != "" && actual != registered.Interface {
					return empty, domain.ErrRoleBindingFacts
				}
				actual = registered.Interface
			}
			if actual == "" || device != "" && actual != device {
				return empty, domain.ErrRoleBindingFacts
			}
			device = actual
		}
		binding.NativeDevice, binding.NativeInterfaceKey = device, key
		return binding, nil
	default:
		return empty, domain.ErrRoleBindingFacts
	}
}

func openWrtTemplateDeclaresIngress(paths []domain.OpenWrtPolicyRouteLease, device, logical string, host netip.Addr) bool {
	return slices.ContainsFunc(paths, func(lease domain.OpenWrtPolicyRouteLease) bool {
		path := lease.Path
		return lease.IngressNetwork == logical && path.Native.Ingress == device && path.Reply != nil &&
			(path.Reply.IPv4.Contains(host) || path.Reply.IPv6.Contains(host))
	})
}

// A template registered against revision zero is provisioning evidence. An
// already published legacy program can only migrate if all its managed
// classifiers are represented by the same explicit desired set.
func devicePolicyCoversExistingClassifiers(active domain.CompilationInputs, bindings []compiler.DevicePolicyBinding) bool {
	has := func(device, key string, host netip.Prefix) bool {
		return slices.ContainsFunc(bindings, func(binding compiler.DevicePolicyBinding) bool {
			return binding.NativeDevice == device && (key == "" || binding.NativeInterfaceKey == key) && slices.Contains(binding.Sources, host)
		})
	}
	switch version, _ := compiler.ReleaseCompilerVersion(active.Capabilities); version {
	case compiler.OpenWrtPolicyReleaseCompiler:
		var c compiler.OpenWrtPolicyCapabilities
		if json.Unmarshal(active.Capabilities.Content, &c) != nil || len(c.Model.Sources) == 0 {
			return false
		}
		return !slices.ContainsFunc(c.Model.Sources, func(s domain.LinuxForwardBlock) bool { return !has(s.Interface, "", s.Source) })
	case compiler.OPNsensePolicyReleaseCompiler:
		var c compiler.OPNsensePolicyCapabilities
		if json.Unmarshal(active.Capabilities.Content, &c) != nil || len(c.Preparation.Program.Model.Sources) == 0 {
			return false
		}
		return !slices.ContainsFunc(c.Preparation.Program.Model.Sources, func(s domain.OPNsensePolicySource) bool { return !has(s.Device, s.InterfaceKey, s.Source) })
	default:
		return false
	}
}
