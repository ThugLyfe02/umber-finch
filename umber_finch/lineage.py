"""Static structural lineage between explicitly supplied authorized binaries."""
from collections import Counter
from . import native_inventory, corpus


def _views(inventory):
    return inventory.get("slices",[inventory])


def compare(before,after):
    left=native_inventory.inspect_file(before)
    right=native_inventory.inspect_file(after)
    # Preserve multiplicity; never assume cross-architecture regions equivalent.
    def extract(inventory):
        rows=Counter()
        categories=set()
        architectures=Counter()
        for view in _views(inventory):
            arch=(view["format"],view["bits"],view["machine"],view["byte_order"])
            architectures[arch]+=1
            for group in view["category_candidates"]:
                categories.add((arch,group))
            for region in view["regions"]:
                identity=(arch,region["kind"],region["sha256"],region["bytes"],corpus.digest(region["flags"]))
                rows[identity]+=1
        return rows,categories,architectures
    a,ac,aa=extract(left)
    b,bc,ba=extract(right)
    shared=a&b
    def category_list(rows):
        return [{"architecture":list(arch),"category":group} for arch,group in sorted(rows)]
    def arches(rows):
        return [{"architecture":list(arch),"slices":count} for arch,count in sorted(rows.items())]
    union=sum((a|b).values())
    return {"schema":"umber-finch.native-lineage/v1","before_sha256":left["sha256"],"after_sha256":right["sha256"],
            "identical_artifact":left["sha256"]==right["sha256"],
            "before_coverage":left["coverage"],"after_coverage":right["coverage"],
            "before_architectures":arches(aa),"after_architectures":arches(ba),
            "shared_region_count":sum(shared.values()),"before_unmatched_regions":sum((a-b).values()),
            "after_unmatched_regions":sum((b-a).values()),"exact_region_jaccard":sum(shared.values())/union if union else None,
            "before_unmatched_bytes":sum(k[3]*n for k,n in (a-b).items()),
            "after_unmatched_bytes":sum(k[3]*n for k,n in (b-a).items()),
            "newly_present_static_categories":category_list(bc-ac),
            "no_longer_present_static_categories":category_list(ac-bc),
            "warning":"Exact region multiset and marker comparison only; unmatched bytes are not unique byte coverage. No behavioral equivalence, semantic disassembly or proof of collection."}


def structural_profile(before,after):
    """Compare coarse, non-executing architecture/region permission profiles."""
    def profile(path):
        inventory=native_inventory.inspect_file(path)
        result=Counter()
        for view in _views(inventory):
            architecture=(view["format"],view["bits"],view["machine"],view["byte_order"])
            for r in view["regions"]:
                # Size bucket and flags avoid equality reliance on raw fingerprints.
                key=(architecture,r["kind"],tuple(sorted(k for k,v in r["flags"].items() if v)),
                     r["bytes"].bit_length(),tuple(r["category_candidates"]))
                result[key]+=1
        return inventory,result
    a,x=profile(before)
    b,y=profile(after)
    union=sum((x|y).values())
    return {"schema":"umber-finch.structural-profile/v1","before_sha256":a["sha256"],"after_sha256":b["sha256"],
            "before_coverage":a["coverage"],"after_coverage":b["coverage"],
            "shared_profiles":sum((x&y).values()),"profile_jaccard":sum((x&y).values())/union if union else None,
            "before_unmatched_profiles":sum((x-y).values()),"after_unmatched_profiles":sum((y-x).values()),
            "warning":"Coarse structural profiles, not instruction semantics, functional equivalence or proof of behavior."}
