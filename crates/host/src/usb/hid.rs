//! What Windows knows of the reports of a device.

use silobox_common::UsbReports;
use windows_sys::Win32::Devices::HumanInterfaceDevice::{
    HIDP_BUTTON_CAPS, HIDP_CAPS, HIDP_LINK_COLLECTION_NODE, HIDP_REPORT_TYPE, HIDP_STATUS_SUCCESS,
    HIDP_VALUE_CAPS, HidD_FreePreparsedData, HidD_GetPreparsedData, HidP_GetButtonCaps,
    HidP_GetCaps, HidP_GetLinkCollectionNodes, HidP_GetValueCaps, HidP_SetUsageValue,
    HidP_SetUsageValueArray, HidP_SetUsages, PHIDP_PREPARSED_DATA,
};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

use super::open;
use super::reports::{Field, Group, write};

/// What Windows has read of a device.
struct About(PHIDP_PREPARSED_DATA);

impl Drop for About {
    fn drop(&mut self) {
        // SAFETY: given by Windows, and nobody else has it.
        unsafe { HidD_FreePreparsedData(self.0) };
    }
}

/// The first bit that is set after the number of the report, once `set` has put something there.
fn first_bit(size: u16, report: u8, set: impl FnOnce(&mut [u8]) -> i32) -> Option<u32> {
    let mut bytes = vec![0; size.into()];
    *bytes.first_mut()? = report;
    if set(&mut bytes) != HIDP_STATUS_SUCCESS {
        return None;
    }
    let place = bytes[1..].iter().position(|b| *b != 0)?;
    Some(place as u32 * 8 + bytes[place + 1].trailing_zeros())
}

impl About {
    fn groups(&self, count: u16) -> Vec<Group> {
        let mut all = vec![HIDP_LINK_COLLECTION_NODE::default(); count.into()];
        let mut size = u32::from(count);
        // SAFETY: there is room for as many as it says.
        let done = unsafe { HidP_GetLinkCollectionNodes(all.as_mut_ptr(), &mut size, self.0) };
        if done != HIDP_STATUS_SUCCESS {
            return Vec::new();
        }
        let group = |node: &HIDP_LINK_COLLECTION_NODE| Group {
            above: node.Parent.into(),
            kind: node._bitfield as u8,
            page: node.LinkUsagePage,
            usage: node.LinkUsage,
        };
        all.iter().take(size as usize).map(group).collect()
    }

    fn values(&self, kind: usize, count: u16, size: u16) -> Vec<Field> {
        let mut all = vec![HIDP_VALUE_CAPS::default(); count.into()];
        let mut count = count;
        let what = kind as HIDP_REPORT_TYPE;
        // SAFETY: there is room for as many as it says.
        let done = unsafe { HidP_GetValueCaps(what, all.as_mut_ptr(), &mut count, self.0) };
        if done != HIDP_STATUS_SUCCESS {
            return Vec::new();
        }
        let field = |caps: &HIDP_VALUE_CAPS| {
            // SAFETY: all of both are numbers.
            let uses = unsafe {
                match caps.IsRange {
                    0 => (caps.Anonymous.NotRange.Usage, caps.Anonymous.NotRange.Usage),
                    _ => (caps.Anonymous.Range.UsageMin, caps.Anonymous.Range.UsageMax),
                }
            };
            let count = caps.ReportCount.max(1);
            let group = caps.LinkCollection;
            let at = first_bit(size, caps.ReportID, |bytes| {
                let (to, long) = (bytes.as_mut_ptr(), bytes.len() as u32);
                // SAFETY: the report has the length that is said, and so do the values.
                unsafe {
                    if caps.IsRange == 0 && count > 1 {
                        let bits = usize::from(caps.BitSize) * usize::from(count);
                        let ones = vec![0xff_u8; bits.div_ceil(8)];
                        let (from, much) = (ones.as_ptr(), ones.len() as u16);
                        HidP_SetUsageValueArray(
                            what,
                            caps.UsagePage,
                            group,
                            uses.0,
                            from,
                            much,
                            self.0,
                            to,
                            long,
                        )
                    } else {
                        let ones = u32::MAX.checked_shr(32 - u32::from(caps.BitSize.min(32)));
                        let ones = ones.unwrap_or(0);
                        HidP_SetUsageValue(
                            what,
                            caps.UsagePage,
                            group,
                            uses.0,
                            ones,
                            self.0,
                            to,
                            long,
                        )
                    }
                }
            })?;
            Some(Field {
                kind,
                report: caps.ReportID,
                at,
                size: caps.BitSize,
                count: if caps.IsRange == 0 {
                    count
                } else {
                    uses.1.saturating_sub(uses.0) + 1
                },
                how: caps.BitField,
                group: group.into(),
                page: caps.UsagePage,
                uses,
                logical: (caps.LogicalMin, caps.LogicalMax),
                physical: (caps.PhysicalMin, caps.PhysicalMax),
                units: (caps.Units, caps.UnitsExp & 0xf),
            })
        };
        let all = all.iter().take(count.into()).filter(|c| c.IsAlias == 0);
        all.filter_map(field).collect()
    }

    fn buttons(&self, kind: usize, count: u16, size: u16) -> Vec<Field> {
        const VARIABLE: u16 = 2;
        let mut all = vec![HIDP_BUTTON_CAPS::default(); count.into()];
        let mut count = count;
        let what = kind as HIDP_REPORT_TYPE;
        // SAFETY: there is room for as many as it says.
        let done = unsafe { HidP_GetButtonCaps(what, all.as_mut_ptr(), &mut count, self.0) };
        if done != HIDP_STATUS_SUCCESS {
            return Vec::new();
        }
        let field = |caps: &HIDP_BUTTON_CAPS| {
            // SAFETY: all of both are numbers.
            let uses = unsafe {
                match caps.IsRange {
                    0 => (caps.Anonymous.NotRange.Usage, caps.Anonymous.NotRange.Usage),
                    _ => (caps.Anonymous.Range.UsageMin, caps.Anonymous.Range.UsageMax),
                }
            };
            let is_variable = caps.BitField & VARIABLE != 0;
            let group = caps.LinkCollection;
            // The first one of a list is said with a zero, which cannot be seen.
            let mut asked = if is_variable { uses.0 } else { uses.1 };
            let at = first_bit(size, caps.ReportID, |bytes| {
                let (to, long, mut one) = (bytes.as_mut_ptr(), bytes.len() as u32, 1);
                // SAFETY: the report has the length that is said, and there is one use.
                unsafe {
                    let page = caps.UsagePage;
                    HidP_SetUsages(what, page, group, &mut asked, &mut one, self.0, to, long)
                }
            })?;
            let many = uses.1.saturating_sub(uses.0) + 1;
            let (at, size, count) = match is_variable {
                true => (at, 1, many),
                // Windows does not say how large each is. It is nearly always this.
                false => (at / 8 * 8, 8, caps.ReportCount.max(1)),
            };
            Some(Field {
                kind,
                report: caps.ReportID,
                at,
                size,
                count,
                how: caps.BitField,
                group: group.into(),
                page: caps.UsagePage,
                uses,
                logical: match is_variable {
                    true => (0, 1),
                    false => (uses.0.into(), uses.1.into()),
                },
                ..Field::default()
            })
        };
        let all = all.iter().take(count.into()).filter(|c| c.IsAlias == 0);
        all.filter_map(field).collect()
    }
}

/// What there is behind one of the names that Windows gives to a device with reports.
pub fn look(path: String) -> Option<UsbReports> {
    let handle = open(&path)?;
    let about = about(handle);
    // SAFETY: just opened, and nobody else has it.
    unsafe { CloseHandle(handle) };
    let about = about?;
    let mut caps = HIDP_CAPS::default();
    // SAFETY: where to leave it.
    if unsafe { HidP_GetCaps(about.0, &mut caps) } != HIDP_STATUS_SUCCESS {
        return None;
    }
    let sizes = [
        caps.InputReportByteLength,
        caps.OutputReportByteLength,
        caps.FeatureReportByteLength,
    ];
    let counts = [
        (caps.NumberInputButtonCaps, caps.NumberInputValueCaps),
        (caps.NumberOutputButtonCaps, caps.NumberOutputValueCaps),
        (caps.NumberFeatureButtonCaps, caps.NumberFeatureValueCaps),
    ];
    let mut fields = Vec::new();
    let mut numbers = [const { Vec::new() }; 3];
    for (kind, (buttons, values)) in counts.into_iter().enumerate() {
        let mut all = about.buttons(kind, buttons, sizes[kind]);
        all.extend(about.values(kind, values, sizes[kind]));
        numbers[kind] = all.iter().map(|f| f.report).filter(|r| *r != 0).collect();
        numbers[kind].sort_unstable();
        numbers[kind].dedup();
        fields.extend(all);
    }
    let groups = about.groups(caps.NumberLinkCollectionNodes);
    let descriptor = write(&groups, fields, sizes.map(|s| s.saturating_sub(1)));
    // Windows has keyboards and mice only for it.
    let is_own = caps.UsagePage == 1 && matches!(caps.Usage, 2 | 6 | 7);
    Some(UsbReports {
        path,
        sizes,
        numbers,
        descriptor,
        is_free: !is_own,
    })
}

fn about(handle: HANDLE) -> Option<About> {
    let mut data = PHIDP_PREPARSED_DATA::default();
    // SAFETY: where to leave it. If it fails, there is nothing to give back.
    let done = unsafe { HidD_GetPreparsedData(handle, &mut data) };
    (done != 0).then_some(About(data))
}
