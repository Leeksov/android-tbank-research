# IDAPython: collapse OLLVM BCF opaque predicates in MIAF libi.so
# Moves the contiguous block of x.N/y.N globals (.bss) into a R/O ".opaque" segment filled with 0 and types them const.
import idautils, idc, ida_segment, ida_bytes, ida_hexrays
def miaf_deobf():
    if ida_segment.get_segm_by_name(".opaque"): return "already"
    bss=[s for s in idautils.Segments() if idc.get_segm_name(s)=='.bss']
    def inbss(ea): return any(s<=ea<idc.get_segm_end(s) for s in bss)
    xs=sorted(ea for ea,n in idautils.Names() if n[:2] in ('x.','y.') and not n.endswith('_ptr') and inbss(ea))
    lo,hi=xs[0],xs[-1]+4
    assert hi-lo==4*len(xs)
    s=ida_segment.segment_t(); s.start_ea=lo; s.end_ea=hi; s.bitness=2; s.perm=ida_segment.SEGPERM_READ; s.type=ida_segment.SEG_DATA
    ida_segment.add_segm_ex(s,".opaque","CONST",ida_segment.ADDSEG_NOSREG)
    ida_bytes.put_bytes(lo,b'\0'*(hi-lo))
    for ea in xs: idc.SetType(ea,"const int;")
    for ea,n in idautils.Names():
        if n[:2] in ('x.','y.') and n.endswith('_ptr'): idc.SetType(ea,"const int *const;")
    ida_hexrays.clear_cached_cfuncs()
    return "opaque %x-%x n=%d"%(lo,hi,len(xs))
