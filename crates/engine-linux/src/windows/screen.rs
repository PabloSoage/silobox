//! Windows for the programs that draw with Vulkan. The drivers of Windows only know the ones of
//! Windows, so this puts what a program has drawn in a window of X, wherever its server is: in the
//! container, in another, or in the computer. The images are as any other for the driver. Each one
//! is brought to memory when the program shows it, and sent through a connection of its own.
//!
//! There is nothing for Wayland: there, only the connection of the program can use its windows.

use std::collections::HashMap;
use std::ffi::{CStr, c_void};
use std::ptr::null;
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ash::DeviceFnV1_0;
use ash::vk::{self, Handle};

use crate::calls::ask;
use crate::errno::Errno;
use crate::thread::Block;

/// The extensions that this file does, and the version of each.
pub const OF_INSTANCE: [(&CStr, u32); 5] = [
    (c"VK_KHR_surface", 25),
    (c"VK_KHR_xcb_surface", 6),
    (c"VK_KHR_xlib_surface", 6),
    (c"VK_KHR_get_surface_capabilities2", 1),
    (c"VK_EXT_headless_surface", 1),
];
pub const OF_DEVICE: [(&CStr, u32); 1] = [(c"VK_KHR_swapchain", 70)];

/// The functions that this file does, and not the driver.
const FUNCTIONS: [&str; 21] = [
    "vkAcquireNextImage2KHR",
    "vkAcquireNextImageKHR",
    "vkCreateHeadlessSurfaceEXT",
    "vkCreateSwapchainKHR",
    "vkCreateXcbSurfaceKHR",
    "vkCreateXlibSurfaceKHR",
    "vkDestroySurfaceKHR",
    "vkDestroySwapchainKHR",
    "vkGetDeviceGroupPresentCapabilitiesKHR",
    "vkGetDeviceGroupSurfacePresentModesKHR",
    "vkGetPhysicalDevicePresentRectanglesKHR",
    "vkGetPhysicalDeviceSurfaceCapabilities2KHR",
    "vkGetPhysicalDeviceSurfaceCapabilitiesKHR",
    "vkGetPhysicalDeviceSurfaceFormats2KHR",
    "vkGetPhysicalDeviceSurfaceFormatsKHR",
    "vkGetPhysicalDeviceSurfacePresentModesKHR",
    "vkGetPhysicalDeviceSurfaceSupportKHR",
    "vkGetPhysicalDeviceXcbPresentationSupportKHR",
    "vkGetPhysicalDeviceXlibPresentationSupportKHR",
    "vkGetSwapchainImagesKHR",
    "vkQueuePresentKHR",
];

/// Whether a function is of this file.
pub fn has(name: &str) -> bool {
    FUNCTIONS.contains(&name)
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where a function of the driver is.
pub type Look<'a> = &'a dyn Fn(&CStr) -> *const c_void;

/// A device that a program has made.
struct Device {
    handle: vk::Device,
    make: DeviceFnV1_0,
    memory: vk::PhysicalDeviceMemoryProperties,
}

/// A queue of a device. Vulkan wants only one thread in it at once, which the program sees to; but
/// it does not know when this uses one.
struct Queue {
    device: Arc<Device>,
    family: u32,
    busy: Mutex<()>,
}

#[derive(Default)]
struct Known {
    devices: HashMap<u64, Arc<Device>>,
    /// In the order in which the program asked for them.
    queues: Vec<(u64, Arc<Queue>)>,
}

static KNOWN: LazyLock<Mutex<Known>> = LazyLock::new(Mutex::default);

/// To be called for each device that a program makes with windows in mind.
///
/// # Safety
/// The device has just been made, and `look` finds its functions.
pub unsafe fn add_device(device: u64, memory: vk::PhysicalDeviceMemoryProperties, look: Look<'_>) {
    let new = Device {
        handle: vk::Device::from_raw(device),
        make: DeviceFnV1_0::load(|name| look(name)),
        memory,
    };
    lock(&KNOWN).devices.insert(device, Arc::new(new));
}

/// The same for a queue that a program gets, if it is new.
pub fn add_queue(device: u64, family: u32, queue: u64) {
    let mut known = lock(&KNOWN);
    if known.queues.iter().any(|q| q.0 == queue) {
        return;
    }
    if let Some(device) = known.devices.get(&device).cloned() {
        let new = Queue {
            device,
            family,
            busy: Mutex::new(()),
        };
        known.queues.push((queue, Arc::new(new)));
    }
}

/// To be called before a device goes away.
pub fn remove_device(device: u64) {
    let mut known = lock(&KNOWN);
    known.devices.remove(&device);
    known
        .queues
        .retain(|q| q.1.device.handle.as_raw() != device);
}

/// Does something with a queue while this file does not use it.
pub fn with_queue(queue: u64, call: impl FnOnce() -> u64) -> u64 {
    match find_queue(queue) {
        Some(found) => {
            let _busy = lock(&found.busy);
            call()
        }
        None => call(),
    }
}

fn find_queue(queue: u64) -> Option<Arc<Queue>> {
    let known = lock(&KNOWN);
    let found = known.queues.iter().find(|q| q.0 == queue);
    found.map(|q| q.1.clone())
}

/// The first queue of a device that can be used for anything of this file.
fn any_queue(device: vk::Device) -> Option<(vk::Queue, Arc<Queue>)> {
    let known = lock(&KNOWN);
    let mut all = known.queues.iter();
    let found = all.find(|q| q.1.device.handle == device)?;
    Some((vk::Queue::from_raw(found.0), found.1.clone()))
}

/// What a program draws on.
struct Surface {
    /// None if nobody sees it.
    window: Option<Mutex<Window>>,
}

/// A window of X, with a connection for it.
struct Window {
    x: X,
    window: u32,
    context: u32,
    depth: u8,
    /// Memory that the server also has, with its number for both and its size.
    shared: Option<Shared>,
    /// Whether to ask for it.
    can_share: bool,
}

struct Shared {
    /// The number of the extension.
    major: u8,
    segment: u32,
    address: u64,
    size: u64,
}

/// The images of a window.
struct Chain {
    device: Arc<Device>,
    surface: *const Surface,
    extent: vk::Extent2D,
    /// The most that one is shown, if it is.
    pace: Option<Duration>,
    images: Vec<Image>,
    /// Which ones the program has, and which was the last that it got.
    taken: Mutex<(Vec<bool>, usize)>,
    free: Condvar,
    shown: Mutex<Instant>,
}

struct Image {
    image: vk::Image,
    memory: vk::DeviceMemory,
    buffer: vk::Buffer,
    buffer_memory: vk::DeviceMemory,
    /// Where the program can see the buffer.
    place: *const u8,
    done: vk::Fence,
    /// The commands that bring it, for the queues of a kind.
    bring: Mutex<Option<(u32, vk::CommandPool, vk::CommandBuffer)>>,
}

const SUCCESS: u64 = 0;

fn answer(result: vk::Result) -> u64 {
    i64::from(result.as_raw()).cast_unsigned()
}

/// Serves a function that [`has`] says that is of here.
///
/// # Safety
/// The arguments are the ones that Vulkan says for that function.
pub unsafe fn serve(block: &mut Block, name: &str, a: &[u64; 16]) -> u64 {
    // SAFETY: as above, and the surfaces and chains are ours, until the program destroys them.
    let done = unsafe {
        match name {
            "vkCreateXcbSurfaceKHR" => {
                let info = &*(a[1] as *const vk::XcbSurfaceCreateInfoKHR<'_>);
                create_surface(block, info.connection as u64, info.window, a[3])
            }
            "vkCreateXlibSurfaceKHR" => {
                let info = &*(a[1] as *const vk::XlibSurfaceCreateInfoKHR<'_>);
                create_surface(block, info.dpy as u64, info.window, a[3])
            }
            "vkCreateHeadlessSurfaceEXT" => {
                let new = Box::into_raw(Box::new(Surface { window: None }));
                (a[3] as *mut u64).write(new as u64);
                Ok(())
            }
            "vkDestroySurfaceKHR" => {
                if a[1] != 0 {
                    let surface = Box::from_raw(a[1] as *mut Surface);
                    if let Some(window) = surface.window {
                        let window = window.into_inner();
                        window.unwrap_or_else(PoisonError::into_inner).close(block);
                    }
                }
                Ok(())
            }
            "vkGetPhysicalDeviceXcbPresentationSupportKHR"
            | "vkGetPhysicalDeviceXlibPresentationSupportKHR" => return 1,
            "vkGetPhysicalDeviceSurfaceSupportKHR" => {
                (a[3] as *mut u32).write(1);
                Ok(())
            }
            "vkGetPhysicalDeviceSurfaceCapabilitiesKHR" => {
                let place = a[2] as *mut vk::SurfaceCapabilitiesKHR;
                capabilities(block, a[1]).map(|c| place.write(c))
            }
            "vkGetPhysicalDeviceSurfaceCapabilities2KHR" => {
                let info = &*(a[1] as *const vk::PhysicalDeviceSurfaceInfo2KHR<'_>);
                let place = a[2] as *mut vk::SurfaceCapabilities2KHR<'_>;
                let new = capabilities(block, info.surface.as_raw());
                new.map(|c| (*place).surface_capabilities = c)
            }
            "vkGetPhysicalDeviceSurfaceFormatsKHR" => {
                return give(&FORMATS, a[2], a[3], |place, new| *place = new);
            }
            "vkGetPhysicalDeviceSurfaceFormats2KHR" => {
                return give(&FORMATS, a[2], a[3], |place, new| {
                    let place: &mut vk::SurfaceFormat2KHR<'_> = place;
                    place.surface_format = new;
                });
            }
            "vkGetPhysicalDeviceSurfacePresentModesKHR" => {
                return give(&MODES, a[2], a[3], |place, new| *place = new);
            }
            "vkGetPhysicalDevicePresentRectanglesKHR" => match capabilities(block, a[1]) {
                Ok(c) => {
                    let all = vk::Rect2D {
                        extent: c.current_extent,
                        ..Default::default()
                    };
                    return give(&[all], a[2], a[3], |place, new| *place = new);
                }
                Err(error) => Err(error),
            },
            "vkGetDeviceGroupPresentCapabilitiesKHR" => {
                let place = &mut *(a[1] as *mut vk::DeviceGroupPresentCapabilitiesKHR<'_>);
                place.present_mask = [0; 32];
                place.present_mask[0] = 1;
                place.modes = vk::DeviceGroupPresentModeFlagsKHR::LOCAL;
                Ok(())
            }
            "vkGetDeviceGroupSurfacePresentModesKHR" => {
                (a[2] as *mut u32).write(vk::DeviceGroupPresentModeFlagsKHR::LOCAL.as_raw());
                Ok(())
            }
            "vkCreateSwapchainKHR" => {
                let info = &*(a[1] as *const vk::SwapchainCreateInfoKHR<'_>);
                create_chain(a[0], info).map(|chain| {
                    let chain = Box::into_raw(Box::new(chain));
                    (a[3] as *mut u64).write(chain as u64);
                })
            }
            "vkDestroySwapchainKHR" => {
                if a[1] != 0 {
                    drop(Box::from_raw(a[1] as *mut Chain));
                }
                Ok(())
            }
            "vkGetSwapchainImagesKHR" => {
                let chain = &*(a[1] as *const Chain);
                let images: Vec<_> = chain.images.iter().map(|i| i.image).collect();
                return give(&images, a[2], a[3], |place, new| *place = new);
            }
            "vkAcquireNextImageKHR" => {
                let after = (vk::Semaphore::from_raw(a[3]), vk::Fence::from_raw(a[4]));
                return acquire(&*(a[1] as *const Chain), a[2], after, a[5] as *mut u32);
            }
            "vkAcquireNextImage2KHR" => {
                let info = &*(a[1] as *const vk::AcquireNextImageInfoKHR<'_>);
                let chain = &*(info.swapchain.as_raw() as *const Chain);
                let after = (info.semaphore, info.fence);
                return acquire(chain, info.timeout, after, a[2] as *mut u32);
            }
            "vkQueuePresentKHR" => {
                let info = &*(a[1] as *const vk::PresentInfoKHR<'_>);
                present(block, a[0], info)
            }
            _ => Err(vk::Result::ERROR_INITIALIZATION_FAILED),
        }
    };
    done.map_or_else(answer, |()| SUCCESS)
}

/// The colors that servers of X have, in the order that they have them.
const FORMATS: [vk::SurfaceFormatKHR; 2] = [
    vk::SurfaceFormatKHR {
        format: vk::Format::B8G8R8A8_UNORM,
        color_space: vk::ColorSpaceKHR::SRGB_NONLINEAR,
    },
    vk::SurfaceFormatKHR {
        format: vk::Format::B8G8R8A8_SRGB,
        color_space: vk::ColorSpaceKHR::SRGB_NONLINEAR,
    },
];

const MODES: [vk::PresentModeKHR; 3] = [
    vk::PresentModeKHR::FIFO,
    vk::PresentModeKHR::MAILBOX,
    vk::PresentModeKHR::IMMEDIATE,
];

/// Gives a list as Vulkan gives them all: without a place, it says how many there are.
unsafe fn give<T: Copy, P>(all: &[T], count: u64, list: u64, put: impl Fn(&mut P, T)) -> u64 {
    let (count, list) = (count as *mut u32, list as *mut P);
    // SAFETY: the caller says that there is a number, and room for as many as it says.
    unsafe {
        if list.is_null() {
            count.write(all.len() as u32);
            return SUCCESS;
        }
        let some = all.len().min(count.read() as usize);
        for (i, &one) in all[..some].iter().enumerate() {
            put(&mut *list.add(i), one);
        }
        count.write(some as u32);
        if some < all.len() {
            answer(vk::Result::INCOMPLETE)
        } else {
            SUCCESS
        }
    }
}

/// Makes a surface for a window. `connection` is the one of the program, of either of the two
/// libraries of X.
unsafe fn create_surface(
    block: &mut Block,
    connection: u64,
    window: u32,
    place: u64,
) -> Result<(), vk::Result> {
    /// Where both have the number of their file, since always.
    const FILE: u64 = 16;
    // SAFETY: the caller says that there is a connection there.
    let file = unsafe { ((connection + FILE) as *const i32).read() };
    let window = Window::open(block, file as u64, window).map_err(|error| {
        if *crate::calls::FAULTS {
            eprintln!("a window of X: {error:?}");
        }
        vk::Result::ERROR_INITIALIZATION_FAILED
    })?;
    let new = Box::new(Surface {
        window: Some(Mutex::new(window)),
    });
    // SAFETY: as above.
    unsafe { (place as *mut u64).write(Box::into_raw(new) as u64) };
    Ok(())
}

unsafe fn capabilities(
    block: &mut Block,
    surface: u64,
) -> Result<vk::SurfaceCapabilitiesKHR, vk::Result> {
    /// What it says when the images decide.
    const ANY: vk::Extent2D = vk::Extent2D {
        width: u32::MAX,
        height: u32::MAX,
    };
    // SAFETY: the caller says that it is one of ours.
    let surface = unsafe { &*(surface as *const Surface) };
    let extent = match &surface.window {
        Some(window) => {
            let size = lock(window).size(block);
            size.map_err(|_| vk::Result::ERROR_SURFACE_LOST_KHR)?
        }
        None => ANY,
    };
    let is_any = extent == ANY;
    let limit = |if_any: u32| vk::Extent2D {
        width: if_any,
        height: if_any,
    };
    Ok(vk::SurfaceCapabilitiesKHR {
        min_image_count: 2,
        max_image_count: 0,
        current_extent: extent,
        min_image_extent: if is_any { limit(1) } else { extent },
        max_image_extent: if is_any { limit(16384) } else { extent },
        max_image_array_layers: 1,
        supported_transforms: vk::SurfaceTransformFlagsKHR::IDENTITY,
        current_transform: vk::SurfaceTransformFlagsKHR::IDENTITY,
        supported_composite_alpha: vk::CompositeAlphaFlagsKHR::OPAQUE
            | vk::CompositeAlphaFlagsKHR::INHERIT,
        supported_usage_flags: vk::ImageUsageFlags::TRANSFER_SRC
            | vk::ImageUsageFlags::TRANSFER_DST
            | vk::ImageUsageFlags::SAMPLED
            | vk::ImageUsageFlags::STORAGE
            | vk::ImageUsageFlags::COLOR_ATTACHMENT
            | vk::ImageUsageFlags::INPUT_ATTACHMENT,
    })
}

impl Device {
    /// Memory for something, of the first kind that has all of one of `wanted`.
    unsafe fn give(
        &self,
        needs: vk::MemoryRequirements,
        wanted: &[vk::MemoryPropertyFlags],
    ) -> Result<vk::DeviceMemory, vk::Result> {
        let kinds = &self.memory.memory_types[..self.memory.memory_type_count as usize];
        let kind = wanted.iter().find_map(|w| {
            let good = |(i, k): (usize, &vk::MemoryType)| {
                needs.memory_type_bits >> i & 1 != 0 && k.property_flags.contains(*w)
            };
            kinds.iter().enumerate().position(good)
        });
        let info = vk::MemoryAllocateInfo::default()
            .allocation_size(needs.size)
            .memory_type_index(kind.ok_or(vk::Result::ERROR_OUT_OF_DEVICE_MEMORY)? as u32);
        let mut memory = vk::DeviceMemory::null();
        // SAFETY: the structures are right, and the device is there while this is.
        unsafe { (self.make.allocate_memory)(self.handle, &info, null(), &mut memory) }
            .result_with_success(memory)
    }

    unsafe fn image(&self, info: &vk::ImageCreateInfo<'_>, size: u64) -> Result<Image, vk::Result> {
        const CACHED: vk::MemoryPropertyFlags = vk::MemoryPropertyFlags::from_raw(
            vk::MemoryPropertyFlags::HOST_VISIBLE.as_raw()
                | vk::MemoryPropertyFlags::HOST_COHERENT.as_raw()
                | vk::MemoryPropertyFlags::HOST_CACHED.as_raw(),
        );
        const PLAIN: vk::MemoryPropertyFlags = vk::MemoryPropertyFlags::from_raw(
            vk::MemoryPropertyFlags::HOST_VISIBLE.as_raw()
                | vk::MemoryPropertyFlags::HOST_COHERENT.as_raw(),
        );
        let mut new = Image {
            image: vk::Image::null(),
            memory: vk::DeviceMemory::null(),
            buffer: vk::Buffer::null(),
            buffer_memory: vk::DeviceMemory::null(),
            place: null(),
            done: vk::Fence::null(),
            bring: Mutex::new(None),
        };
        let (make, device) = (&self.make, self.handle);
        // SAFETY: as above. If something fails, what there is goes away with all the rest.
        let done = unsafe {
            (|| {
                (make.create_image)(device, info, null(), &mut new.image).result()?;
                let mut needs = vk::MemoryRequirements::default();
                (make.get_image_memory_requirements)(device, new.image, &mut needs);
                let near = vk::MemoryPropertyFlags::DEVICE_LOCAL;
                new.memory = self.give(needs, &[near, vk::MemoryPropertyFlags::empty()])?;
                (make.bind_image_memory)(device, new.image, new.memory, 0).result()?;
                let info = vk::BufferCreateInfo::default()
                    .size(size)
                    .usage(vk::BufferUsageFlags::TRANSFER_DST);
                (make.create_buffer)(device, &info, null(), &mut new.buffer).result()?;
                (make.get_buffer_memory_requirements)(device, new.buffer, &mut needs);
                new.buffer_memory = self.give(needs, &[CACHED, PLAIN])?;
                (make.bind_buffer_memory)(device, new.buffer, new.buffer_memory, 0).result()?;
                let (all, none) = (vk::WHOLE_SIZE, vk::MemoryMapFlags::empty());
                let mut place = std::ptr::null_mut();
                (make.map_memory)(device, new.buffer_memory, 0, all, none, &mut place).result()?;
                new.place = place.cast_const().cast();
                let info = vk::FenceCreateInfo::default();
                (make.create_fence)(device, &info, null(), &mut new.done).result()
            })()
        };
        if let Err(error) = done {
            // SAFETY: nobody has used it.
            unsafe { self.remove(&new) };
            return Err(error);
        }
        Ok(new)
    }

    unsafe fn remove(&self, image: &Image) {
        let (make, device) = (&self.make, self.handle);
        // SAFETY: the caller says that nobody uses them. What is not there does no harm.
        unsafe {
            if let Some((_, pool, _)) = lock(&image.bring).take() {
                (make.destroy_command_pool)(device, pool, null());
            }
            (make.destroy_fence)(device, image.done, null());
            (make.destroy_buffer)(device, image.buffer, null());
            (make.free_memory)(device, image.buffer_memory, null());
            (make.destroy_image)(device, image.image, null());
            (make.free_memory)(device, image.memory, null());
        }
    }

    /// The commands that bring an image to its buffer, for queues of a family.
    unsafe fn commands(
        &self,
        image: &Image,
        extent: vk::Extent2D,
        family: u32,
    ) -> Result<vk::CommandBuffer, vk::Result> {
        let mut bring = lock(&image.bring);
        if let Some((_, _, commands)) = bring.filter(|b| b.0 == family) {
            return Ok(commands);
        }
        let (make, device) = (&self.make, self.handle);
        // SAFETY: the structures are right, and the last use of the old ones has ended.
        unsafe {
            if let Some((_, pool, _)) = bring.take() {
                (make.destroy_command_pool)(device, pool, null());
            }
            let info = vk::CommandPoolCreateInfo::default().queue_family_index(family);
            let mut pool = vk::CommandPool::null();
            (make.create_command_pool)(device, &info, null(), &mut pool).result()?;
            let info = vk::CommandBufferAllocateInfo::default()
                .command_pool(pool)
                .command_buffer_count(1);
            let mut commands = vk::CommandBuffer::null();
            let made = (make.allocate_command_buffers)(device, &info, &mut commands);
            *bring = Some((family, pool, commands));
            made.result()?;
            // It is not called through the loader, which writes there who it is for.
            let info = vk::CommandBufferBeginInfo::default();
            (make.begin_command_buffer)(commands, &info).result()?;
            let part = vk::ImageSubresourceRange {
                aspect_mask: vk::ImageAspectFlags::COLOR,
                level_count: 1,
                layer_count: 1,
                ..Default::default()
            };
            let ignored = vk::QUEUE_FAMILY_IGNORED;
            let to = vk::ImageMemoryBarrier::default()
                .src_access_mask(vk::AccessFlags::MEMORY_WRITE)
                .dst_access_mask(vk::AccessFlags::TRANSFER_READ)
                .old_layout(vk::ImageLayout::PRESENT_SRC_KHR)
                .new_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)
                .src_queue_family_index(ignored)
                .dst_queue_family_index(ignored)
                .image(image.image)
                .subresource_range(part);
            let back = vk::ImageMemoryBarrier {
                src_access_mask: vk::AccessFlags::TRANSFER_READ,
                dst_access_mask: vk::AccessFlags::MEMORY_READ,
                old_layout: to.new_layout,
                new_layout: to.old_layout,
                ..to
            };
            let seen = vk::BufferMemoryBarrier::default()
                .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
                .dst_access_mask(vk::AccessFlags::HOST_READ)
                .src_queue_family_index(ignored)
                .dst_queue_family_index(ignored)
                .buffer(image.buffer)
                .size(vk::WHOLE_SIZE);
            let (all, copy) = (
                vk::PipelineStageFlags::ALL_COMMANDS,
                vk::PipelineStageFlags::TRANSFER,
            );
            let none = vk::DependencyFlags::empty();
            let barrier = make.cmd_pipeline_barrier;
            barrier(commands, all, copy, none, 0, null(), 0, null(), 1, &to);
            let region = vk::BufferImageCopy {
                image_subresource: vk::ImageSubresourceLayers {
                    aspect_mask: vk::ImageAspectFlags::COLOR,
                    layer_count: 1,
                    ..Default::default()
                },
                image_extent: extent.into(),
                ..Default::default()
            };
            let layout = vk::ImageLayout::TRANSFER_SRC_OPTIMAL;
            let copy_image = make.cmd_copy_image_to_buffer;
            copy_image(commands, image.image, layout, image.buffer, 1, &region);
            let end = all | vk::PipelineStageFlags::HOST;
            barrier(commands, copy, end, none, 0, null(), 1, &seen, 1, &back);
            (make.end_command_buffer)(commands).result()?;
            Ok(commands)
        }
    }
}

unsafe fn create_chain(
    device: u64,
    info: &vk::SwapchainCreateInfoKHR<'_>,
) -> Result<Chain, vk::Result> {
    /// How often a screen shows something, for the ones that wait for it. Servers of X do not say.
    const SCREEN: Duration = Duration::from_nanos(16_666_667);
    let device = lock(&KNOWN).devices.get(&device).cloned();
    let device = device.ok_or(vk::Result::ERROR_INITIALIZATION_FAILED)?;
    let is_mutable = info
        .flags
        .contains(vk::SwapchainCreateFlagsKHR::MUTABLE_FORMAT);
    let flags = match is_mutable {
        true => vk::ImageCreateFlags::MUTABLE_FORMAT | vk::ImageCreateFlags::EXTENDED_USAGE,
        false => vk::ImageCreateFlags::empty(),
    };
    let extent = info.image_extent;
    let mut image = vk::ImageCreateInfo::default()
        .flags(flags)
        .image_type(vk::ImageType::TYPE_2D)
        .format(info.image_format)
        .extent(extent.into())
        .mip_levels(1)
        .array_layers(info.image_array_layers)
        .samples(vk::SampleCountFlags::TYPE_1)
        .tiling(vk::ImageTiling::OPTIMAL)
        .usage(info.image_usage | vk::ImageUsageFlags::TRANSFER_SRC)
        .sharing_mode(info.image_sharing_mode);
    image.queue_family_index_count = info.queue_family_index_count;
    image.p_queue_family_indices = info.p_queue_family_indices;
    // Which formats it is going to be seen in, if it is said.
    let mut link = info.p_next.cast::<vk::BaseInStructure<'_>>();
    // SAFETY: the caller says that all of it is right.
    while let Some(next) = unsafe { link.as_ref() }
        && next.s_type != vk::StructureType::IMAGE_FORMAT_LIST_CREATE_INFO
    {
        link = next.p_next;
    }
    // SAFETY: it says what it is.
    let formats = unsafe { link.cast::<vk::ImageFormatListCreateInfo<'_>>().as_ref() };
    let formats = formats.map(|f| vk::ImageFormatListCreateInfo {
        p_next: null(),
        ..*f
    });
    if let Some(formats) = &formats {
        image.p_next = std::ptr::from_ref(formats).cast();
    }
    let count = info.min_image_count.max(2);
    let mut chain = Chain {
        device: device.clone(),
        surface: info.surface.as_raw() as *const Surface,
        extent,
        pace: (info.present_mode == vk::PresentModeKHR::FIFO
            || info.present_mode == vk::PresentModeKHR::FIFO_RELAXED)
            .then_some(SCREEN),
        images: Vec::new(),
        taken: Mutex::new((vec![false; count as usize], 0)),
        free: Condvar::new(),
        shown: Mutex::new(Instant::now()),
    };
    let size = u64::from(extent.width) * u64::from(extent.height) * 4;
    for _ in 0..count {
        // SAFETY: as above. If there are too few, the ones that there are go away with the chain.
        chain.images.push(unsafe { device.image(&image, size)? });
    }
    Ok(chain)
}

impl Drop for Chain {
    fn drop(&mut self) {
        for image in &self.images {
            // SAFETY: the program does not use them any more, and nothing here is left halfway.
            unsafe { self.device.remove(image) };
        }
    }
}

/// Gives an image to the program, and says so to the driver: `after` is what waits for it.
unsafe fn acquire(
    chain: &Chain,
    timeout: u64,
    after: (vk::Semaphore, vk::Fence),
    place: *mut u32,
) -> u64 {
    let start = Instant::now();
    let limit = Duration::from_nanos(timeout);
    let mut taken = lock(&chain.taken);
    let which = loop {
        let (all, last) = &mut *taken;
        // The one that was used longest ago.
        let count = all.len();
        let free = (1..=count).map(|i| (*last + i) % count).find(|&i| !all[i]);
        if let Some(free) = free {
            all[free] = true;
            *last = free;
            break free;
        }
        let left = limit.saturating_sub(start.elapsed());
        if left.is_zero() {
            return answer(match timeout {
                0 => vk::Result::NOT_READY,
                _ => vk::Result::TIMEOUT,
            });
        }
        let waited = chain.free.wait_timeout(taken, left);
        taken = waited.unwrap_or_else(PoisonError::into_inner).0;
    };
    drop(taken);
    let (semaphore, fence) = after;
    if !semaphore.is_null() || !fence.is_null() {
        let Some((queue, known)) = any_queue(chain.device.handle) else {
            return answer(vk::Result::ERROR_DEVICE_LOST);
        };
        let all = [semaphore];
        let mut info = vk::SubmitInfo::default();
        if !semaphore.is_null() {
            info = info.signal_semaphores(&all);
        }
        let _busy = lock(&known.busy);
        // SAFETY: the caller says that nothing waits for them yet.
        let done = unsafe { (chain.device.make.queue_submit)(queue, 1, &info, fence) };
        if done != vk::Result::SUCCESS {
            return answer(done);
        }
    }
    // SAFETY: the caller says that it is right.
    unsafe { place.write(which as u32) };
    SUCCESS
}

/// Shows images, once what they wait for is done.
unsafe fn present(
    block: &mut Block,
    queue: u64,
    info: &vk::PresentInfoKHR<'_>,
) -> Result<(), vk::Result> {
    let known = find_queue(queue).ok_or(vk::Result::ERROR_DEVICE_LOST)?;
    let count = info.swapchain_count as usize;
    // SAFETY: the caller says that the lists have as many as it says, and that the chains are ours.
    let all: Vec<(&Chain, usize)> = unsafe {
        (0..count)
            .map(|i| {
                let chain = info.p_swapchains.add(i).read().as_raw() as *const Chain;
                (&*chain, info.p_image_indices.add(i).read() as usize)
            })
            .collect()
    };
    let make = &known.device.make;
    let device = known.device.handle;
    // SAFETY: as above, and the structures are right.
    unsafe {
        let mut commands = Vec::new();
        for (chain, which) in &all {
            let image = chain.images.get(*which);
            let image = image.ok_or(vk::Result::ERROR_OUT_OF_DATE_KHR)?;
            commands.push(known.device.commands(image, chain.extent, known.family)?);
        }
        let stages = vec![vk::PipelineStageFlags::ALL_COMMANDS; info.wait_semaphore_count as usize];
        let mut submit = vk::SubmitInfo::default()
            .command_buffers(&commands)
            .wait_dst_stage_mask(&stages);
        submit.wait_semaphore_count = info.wait_semaphore_count;
        submit.p_wait_semaphores = info.p_wait_semaphores;
        if let Some((chain, which)) = all.first() {
            let done = chain.images[*which].done;
            {
                let _busy = lock(&known.busy);
                let queue = vk::Queue::from_raw(queue);
                (make.queue_submit)(queue, 1, &submit, done).result()?;
            }
            (make.wait_for_fences)(device, 1, &done, vk::TRUE, u64::MAX).result()?;
            (make.reset_fences)(device, 1, &done).result()?;
        }
    }
    let mut worst = Ok(());
    for (i, (chain, which)) in all.into_iter().enumerate() {
        let done = chain.show(block, which);
        if !info.p_results.is_null() {
            let result = done.err().unwrap_or(vk::Result::SUCCESS);
            // SAFETY: as above.
            unsafe { info.p_results.add(i).write(result) };
        }
        // Those that are mistakes are below zero.
        if worst.is_ok() || done.is_err_and(|e| e.as_raw() < 0) {
            worst = done;
        }
    }
    worst
}

impl Chain {
    /// Shows an image that is already in its buffer, and gives it back.
    fn show(&self, block: &mut Block, which: usize) -> Result<(), vk::Result> {
        // SAFETY: Vulkan wants the surface to be there while its chain is.
        let surface = unsafe { &*self.surface };
        let done = match &surface.window {
            Some(window) => {
                let place = self.images[which].place;
                lock(window).draw(block, place, self.extent)
            }
            None => Ok(self.extent),
        };
        if let Some(pace) = self.pace {
            let mut shown = lock(&self.shown);
            let next = *shown + pace;
            let now = Instant::now();
            if next > now {
                std::thread::sleep(next - now);
                *shown = next;
            } else {
                *shown = now;
            }
        }
        lock(&self.taken).0[which] = false;
        self.free.notify_one();
        match done {
            Ok(size) if size == self.extent => Ok(()),
            // It has been seen, but the window is not as it was.
            Ok(_) => Err(vk::Result::SUBOPTIMAL_KHR),
            Err(_) => Err(vk::Result::ERROR_SURFACE_LOST_KHR),
        }
    }
}

/// A connection with a server of X. It is of the program, as if a library of it had made it.
struct X {
    file: u64,
    /// Memory where both the program and this can write, to put the messages.
    room: u64,
    /// The next name for something new.
    name: u32,
    /// The largest message, in bytes.
    most: u64,
    /// Whether the server is in the same container, and not across a network.
    is_near: bool,
}

const ROOM: u64 = 64 << 10;

/// The requests of X that are needed.
mod request {
    pub const GET_GEOMETRY: u8 = 14;
    pub const CREATE_CONTEXT: u8 = 55;
    pub const PUT_IMAGE: u8 = 72;
    pub const QUERY_EXTENSION: u8 = 98;
}

/// The calls of Linux that are needed.
mod call {
    pub const READ: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const OPEN: u64 = 2;
    pub const CLOSE: u64 = 3;
    pub const MMAP: u64 = 9;
    pub const MUNMAP: u64 = 11;
    pub const SHMGET: u64 = 29;
    pub const SHMAT: u64 = 30;
    pub const SHMCTL: u64 = 31;
    pub const SOCKET: u64 = 41;
    pub const CONNECT: u64 = 42;
    pub const GETPEERNAME: u64 = 52;
    pub const SHMDT: u64 = 67;
}

/// The same call until no signal stops it. The program sees them when this ends.
fn insist(block: &mut Block, number: u64, a: [u64; 6]) -> Result<u64, Errno> {
    loop {
        match ask(block, number, a) {
            Err(Errno::INTR) => std::thread::sleep(Duration::from_millis(1)),
            done => return done,
        }
    }
}

impl X {
    /// Connects where `file` is connected.
    fn connect(&mut self, block: &mut Block, file: u64) -> Result<(), Errno> {
        const NEAR: u16 = 1;
        const STREAM: u64 = 0o200_0001;
        /// Port of the first screen in a network.
        const PORT: u16 = 6000;
        /// After the address.
        const SIZE: usize = 256;
        self.room()[SIZE..SIZE + 4].copy_from_slice(&(SIZE as u32).to_le_bytes());
        let (at, size) = (self.room, self.room + SIZE as u64);
        ask(block, call::GETPEERNAME, [file, at, size, 0, 0, 0])?;
        let size = number(self.room(), SIZE) as usize;
        let address = self.room()[..size.clamp(2, SIZE)].to_vec();
        let family = half(&address, 0);
        self.is_near = family == NEAR;
        let screen = if self.is_near {
            let digits = address.iter().rev().skip_while(|b| **b == 0);
            let digits = digits.take_while(|b| b.is_ascii_digit()).copied();
            let mut digits: Vec<u8> = digits.collect();
            digits.reverse();
            String::from_utf8(digits).unwrap_or_default()
        } else {
            let port = u16::from_be_bytes([address[2], address[3]]);
            port.wrapping_sub(PORT).to_string()
        };
        let secret = self.secret(block, &screen);
        self.file = ask(block, call::SOCKET, [family.into(), STREAM, 0, 0, 0, 0])?;
        self.room()[..address.len()].copy_from_slice(&address);
        let a = [self.file, self.room, address.len() as u64, 0, 0, 0];
        insist(block, call::CONNECT, a)?;
        // How the numbers go, and the version, 11.0.
        let mut hello = vec![b'l', 0, 11, 0, 0, 0];
        let name: &[u8] = if secret.is_empty() { b"" } else { COOKIE };
        hello.extend((name.len() as u16).to_le_bytes());
        hello.extend((secret.len() as u16).to_le_bytes());
        hello.extend([0; 2]);
        for text in [name, &secret] {
            hello.extend(text);
            hello.resize(hello.len().next_multiple_of(4), 0);
        }
        self.send(block, &hello)?;
        let start = self.receive(block, 8)?;
        let (good, size) = (start[0] == 1, usize::from(half(start, 6)) * 4);
        if !(20..=ROOM as usize).contains(&size) || !good {
            return Err(Errno::ACCES);
        }
        let facts = self.receive(block, size)?;
        (self.name, self.most) = (number(facts, 4), u64::from(half(facts, 18)) * 4);
        Ok(())
    }

    /// What proves that the program may use a screen, if there is something.
    fn secret(&mut self, block: &mut Block, screen: &str) -> Vec<u8> {
        let all = self
            .contents(block, "/proc/self/environ")
            .unwrap_or_default();
        let value = |name: &str| {
            let mut all = all.split(|b| *b == 0);
            let found = all.find_map(|v| v.strip_prefix(name.as_bytes()));
            found.map(|v| String::from_utf8_lossy(v).into_owned())
        };
        let path = value("XAUTHORITY=").or_else(|| Some(value("HOME=")? + "/.Xauthority"));
        let bytes = path.and_then(|p| self.contents(block, &p).ok());
        find_secret(&bytes.unwrap_or_default(), screen).unwrap_or_default()
    }

    /// What a file of the program has.
    fn contents(&mut self, block: &mut Block, path: &str) -> Result<Vec<u8>, Errno> {
        if path.len() >= ROOM as usize {
            return Err(Errno::INVAL);
        }
        self.room()[..path.len()].copy_from_slice(path.as_bytes());
        self.room()[path.len()] = 0;
        let file = ask(block, call::OPEN, [self.room, 0, 0, 0, 0, 0])?;
        let mut out = Vec::new();
        let done = loop {
            match insist(block, call::READ, [file, self.room, ROOM, 0, 0, 0]) {
                Ok(0) => break Ok(()),
                Ok(some) => out.extend_from_slice(&self.room()[..some as usize]),
                Err(error) => break Err(error),
            }
        };
        let _ = ask(block, call::CLOSE, [file, 0, 0, 0, 0, 0]);
        done.map(|()| out)
    }

    /// The room for messages.
    fn room(&mut self) -> &mut [u8] {
        // SAFETY: it is there while this is, and nobody else knows of it.
        unsafe { std::slice::from_raw_parts_mut(self.room as *mut u8, ROOM as usize) }
    }

    fn send_from(&self, block: &mut Block, mut at: u64, mut size: u64) -> Result<(), Errno> {
        while size > 0 {
            let sent = insist(block, call::WRITE, [self.file, at, size, 0, 0, 0])?;
            (at, size) = (at + sent, size - sent);
        }
        Ok(())
    }

    fn send(&mut self, block: &mut Block, message: &[u8]) -> Result<(), Errno> {
        self.room()[..message.len()].copy_from_slice(message);
        self.send_from(block, self.room, message.len() as u64)
    }

    fn receive(&mut self, block: &mut Block, size: usize) -> Result<&[u8], Errno> {
        let mut there = 0;
        while there < size {
            let (at, left) = (self.room + there as u64, (size - there) as u64);
            match insist(block, call::READ, [self.file, at, left, 0, 0, 0])? {
                0 => return Err(Errno::PIPE),
                some => there += some as usize,
            }
        }
        Ok(&self.room()[..size])
    }

    /// Waits for the answer to the last message. Whatever was wrong until then counts as wrong.
    fn reply(&mut self, block: &mut Block) -> Result<[u8; 32], Errno> {
        let mut wrong = false;
        loop {
            let mut answer = [0; 32];
            answer.copy_from_slice(self.receive(block, 32)?);
            match answer[0] {
                0 => {
                    wrong = true;
                    // It may be of the last one, and then there is nothing else.
                    if answer[10] == request::GET_GEOMETRY {
                        return Err(Errno::INVAL);
                    }
                }
                1 => {
                    let mut more = number(&answer, 4) as usize * 4;
                    while more > 0 {
                        more -= self.receive(block, more.min(ROOM as usize))?.len();
                    }
                    return if wrong { Err(Errno::IO) } else { Ok(answer) };
                }
                // Something that happens, which nobody has asked for.
                _ => {}
            }
        }
    }

    /// The number of an extension of the server, if it has it.
    fn extension(&mut self, block: &mut Block, name: &str) -> Result<Option<u8>, Errno> {
        let mut message = vec![request::QUERY_EXTENSION, 0];
        message.extend((2 + name.len().div_ceil(4) as u16).to_le_bytes());
        message.extend((name.len() as u16).to_le_bytes());
        message.extend([0; 2]);
        message.extend(name.as_bytes());
        message.resize(message.len().next_multiple_of(4), 0);
        self.send(block, &message)?;
        let answer = self.reply(block)?;
        Ok((answer[8] != 0).then_some(answer[9]))
    }

    fn new_name(&mut self) -> u32 {
        self.name += 1;
        self.name
    }

    fn close(&self, block: &mut Block) {
        let _ = ask(block, call::CLOSE, [self.file, 0, 0, 0, 0, 0]);
        let _ = ask(block, call::MUNMAP, [self.room, ROOM, 0, 0, 0, 0]);
    }
}

/// The only way to prove it that is in use.
const COOKIE: &[u8] = b"MIT-MAGIC-COOKIE-1";

/// The secret for a screen in the contents of `.Xauthority`: for each, the kind of its address, and
/// then this, its number, the way and the secret, with the size of each before.
fn find_secret(bytes: &[u8], screen: &str) -> Option<Vec<u8>> {
    let mut at = 0;
    loop {
        at += 2;
        let mut next = || {
            let size = u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?);
            let text = bytes.get(at + 2..at + 2 + usize::from(size))?;
            at += 2 + text.len();
            Some(text)
        };
        let (_, number, way, secret) = (next()?, next()?, next()?, next()?);
        if way == COOKIE && (number.is_empty() || number == screen.as_bytes()) {
            return Some(secret.to_vec());
        }
    }
}

fn number(bytes: &[u8], at: usize) -> u32 {
    u32::from(half(bytes, at)) | u32::from(half(bytes, at + 2)) << 16
}

fn half(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

/// Joins the numbers of a message.
fn words(all: &[u32]) -> Vec<u8> {
    all.iter().flat_map(|w| w.to_le_bytes()).collect()
}

impl Window {
    /// Connects with the server where `file` is connected, for one of its windows.
    fn open(block: &mut Block, file: u64, window: u32) -> Result<Self, Errno> {
        const READ_AND_WRITE: u64 = 3;
        const PRIVATE: u64 = 0x22;
        let a = [0, ROOM, READ_AND_WRITE, PRIVATE, u64::MAX, 0];
        let room = ask(block, call::MMAP, a)?;
        let mut x = X {
            file: u64::MAX,
            room,
            name: 0,
            most: 0,
            is_near: false,
        };
        match x.connect(block, file) {
            Ok(()) => {}
            Err(error) => {
                x.close(block);
                return Err(error);
            }
        }
        let mut new = Self {
            x,
            window,
            context: 0,
            depth: 0,
            shared: None,
            can_share: false,
        };
        match new.start(block) {
            Ok(()) => Ok(new),
            Err(error) => {
                new.close(block);
                Err(error)
            }
        }
    }

    fn start(&mut self, block: &mut Block) -> Result<(), Errno> {
        let _ = self.size(block)?;
        self.context = self.x.new_name();
        let kind = u32::from(request::CREATE_CONTEXT) | 4 << 16;
        let message = words(&[kind, self.context, self.window, 0]);
        self.x.send(block, &message)?;
        if let Some(large) = self.x.extension(block, "BIG-REQUESTS")? {
            self.x.send(block, &[large, 0, 1, 0])?;
            let answer = self.x.reply(block)?;
            self.x.most = u64::from(number(&answer, 8)) * 4;
        }
        self.can_share = self.x.is_near && self.x.extension(block, "MIT-SHM")?.is_some();
        Ok(())
    }

    /// Its size now.
    fn size(&mut self, block: &mut Block) -> Result<vk::Extent2D, Errno> {
        let kind = u32::from(request::GET_GEOMETRY) | 2 << 16;
        let message = words(&[kind, self.window]);
        self.x.send(block, &message)?;
        let answer = self.x.reply(block)?;
        self.depth = answer[1];
        Ok(vk::Extent2D {
            width: half(&answer, 16).into(),
            height: half(&answer, 18).into(),
        })
    }

    /// Draws all of it, with four bytes for each point. Returns the size that it has then.
    fn draw(
        &mut self,
        block: &mut Block,
        from: *const u8,
        extent: vk::Extent2D,
    ) -> Result<vk::Extent2D, Errno> {
        let row = u64::from(extent.width) * 4;
        let size = row * u64::from(extent.height);
        if self.can_share && self.share(block, size).is_err() {
            // The server is elsewhere, or does not want to.
            self.can_share = false;
        }
        let whole = extent.width | extent.height << 16;
        if let (Some(shared), true) = (&self.shared, self.can_share) {
            // SAFETY: both are as large as that, and the server has finished with the last one.
            unsafe {
                std::ptr::copy_nonoverlapping(from, shared.address as *mut u8, size as usize);
            }
            // The third request: from where in it, how much, and to where in the window. Two for
            // `ZPixmap`, and nothing to be told when it is done.
            let message = words(&[
                u32::from(shared.major) | 3 << 8 | 10 << 16,
                self.window,
                self.context,
                whole,
                0,
                whole,
                0,
                u32::from(self.depth) | 2 << 8,
                shared.segment,
                0,
            ]);
            self.x.send(block, &message)?;
            return self.size(block);
        }
        let rows = ((self.x.most.saturating_sub(28)) / row.max(1)).min(extent.height.into());
        if rows == 0 {
            return Err(Errno::INVAL);
        }
        let mut done = 0;
        while done < u64::from(extent.height) {
            let some = rows.min(u64::from(extent.height) - done);
            let bytes = some * row;
            // Two for `ZPixmap`. With zero in the place of the size, it comes after.
            let message = words(&[
                u32::from(request::PUT_IMAGE) | 2 << 8,
                7 + (bytes / 4) as u32,
                self.window,
                self.context,
                extent.width | (some as u32) << 16,
                (done as u32) << 16,
                u32::from(self.depth) << 8,
            ]);
            self.x.send(block, &message)?;
            self.x.send_from(block, from as u64 + done * row, bytes)?;
            done += some;
        }
        // Not too far ahead of it, and to know whether the window is still there.
        self.size(block)
    }

    /// Makes memory that the server has too, at least so large.
    fn share(&mut self, block: &mut Block, size: u64) -> Result<(), Errno> {
        const PRIVATE: u64 = 0;
        const CREATE: u64 = 0o1644;
        const REMOVE: u64 = 0;
        if self.shared.as_ref().is_some_and(|s| s.size >= size) {
            return Ok(());
        }
        let major = self.x.extension(block, "MIT-SHM")?.ok_or(Errno::INVAL)?;
        self.leave_shared(block);
        let id = ask(block, call::SHMGET, [PRIVATE, size, CREATE, 0, 0, 0])?;
        let address = ask(block, call::SHMAT, [id, 0, 0, 0, 0, 0]);
        let segment = self.x.new_name();
        let attached = address.and_then(|address| {
            let kind = u32::from(major) | 1 << 8 | 4 << 16;
            // It only has to read it.
            let message = words(&[kind, segment, id as u32, 1]);
            self.x.send(block, &message)?;
            // If it could not, the answer to this comes with a mistake before.
            if let Err(error) = self.size(block) {
                let _ = ask(block, call::SHMDT, [address, 0, 0, 0, 0, 0]);
                return Err(error);
            }
            Ok(address)
        });
        // It goes away when both leave it.
        let _ = ask(block, call::SHMCTL, [id, REMOVE, 0, 0, 0, 0]);
        self.shared = Some(Shared {
            major,
            segment,
            address: attached?,
            size,
        });
        Ok(())
    }

    fn leave_shared(&mut self, block: &mut Block) {
        if let Some(old) = self.shared.take() {
            let kind = u32::from(old.major) | 2 << 8 | 2 << 16;
            let _ = self.x.send(block, &words(&[kind, old.segment]));
            let _ = ask(block, call::SHMDT, [old.address, 0, 0, 0, 0, 0]);
        }
    }

    fn close(mut self, block: &mut Block) {
        self.leave_shared(block);
        self.x.close(block);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secret_of_a_screen_is_found() {
        let entry = |number: &str, way: &[u8], secret: &[u8]| {
            let mut out = vec![1, 0];
            for text in [b"host", number.as_bytes(), way, secret] {
                out.extend((text.len() as u16).to_be_bytes());
                out.extend(text);
            }
            out
        };
        let all = [
            entry("1", COOKIE, b"one"),
            entry("2", b"OTHER", b"no"),
            entry("2", COOKIE, b"two"),
        ]
        .concat();
        assert_eq!(find_secret(&all, "2").as_deref(), Some(&b"two"[..]));
        assert_eq!(find_secret(&all, "3"), None);
        assert_eq!(find_secret(&all[..all.len() - 1], "2"), None);
        assert_eq!(find_secret(&[], "0"), None);
    }

    #[test]
    fn the_functions_of_windows_are_known() {
        let all = include_str!("../vulkan.txt");
        for name in FUNCTIONS {
            assert!(all.contains(&format!("{name} ")), "{name}");
        }
    }
}
